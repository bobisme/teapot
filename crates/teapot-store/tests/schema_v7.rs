//! Schema version 7 (bn-39r3, `sql/v7_m4_origins.sql`): a project at
//! version 6 with sessions migrates under the engine lock, keeps its
//! sessions with empty origins, and passes the read-only check and
//! `projects verify`; the new columns hold what they should.

use rusqlite::Connection;
use teapot_core::session::SessionName;
use teapot_store::open::{open_read, open_write};
use teapot_store::project::ProjectDir;
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated};
use teapot_store::sessions;
use teapot_store::verify::{VerifyOptions, verify};

/// Version 6 rows: a session with a cookie and a header, its secret, and a
/// site-map node.
const V6_FIXTURE: &str = r#"
    INSERT INTO project (singleton, id, created_at)
        VALUES (1, '0123456789abcdef0123456789abcdef', 0);
    INSERT INTO sessions (name, created_at, updated_at, jar, headers)
        VALUES ('alice', 1, 2,
                '[{"name":"sid","value":"v","domain":"app.example","host_only":true,"path":"/","expires":null,"secure":true,"http_only":true,"same_site":"lax","created_at":1,"last_access_at":1}]',
                '[["Authorization","Bearer t"]]');
    INSERT INTO session_secrets (session, name, value, created_at)
        VALUES ('alice', 'password', x'707721', 1);
    INSERT INTO sitemap_nodes (id, shape_key, scheme, host, port, method, template)
        VALUES (1, 'k1', 'https', 'app.example', 443, 'POST', '/graphql');
"#;

#[test]
fn version_seven_is_the_last_of_m4() {
    // Version 8 (tests/schema_m5.rs, bn-2qw2) follows it.
    const { assert!(LATEST >= 7) };
    assert_eq!(MIGRATIONS[6].version, 7);
}

#[test]
fn a_version_six_project_keeps_its_sessions_with_no_origins() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    drop(dir.acquire("layout").expect("layout"));
    let db = dir.db_path();
    std::fs::remove_file(&db).expect("remove the latest database");
    for side in teapot_store::open::side_files(&db) {
        let _ = std::fs::remove_file(side);
    }
    {
        let mut conn = Connection::open(&db).expect("create");
        conn.pragma_update(None, "foreign_keys", true).expect("fk");
        let done = schema::apply(&mut conn, &MIGRATIONS[..6]).expect("versions 1 to 6");
        assert_eq!(done, Migrated { from: 0, to: 6 });
        conn.execute_batch(V6_FIXTURE).expect("fixture");
    }

    let acquired = dir.acquire("m4").expect("acquire migrates");
    assert_eq!(
        acquired.migrated,
        Migrated {
            from: 6,
            to: LATEST
        }
    );
    {
        let conn = open_write(&dir, &acquired.lock).expect("open");
        let alice = SessionName::new("alice").expect("name");
        let session = sessions::load(&conn, &alice)
            .expect("load")
            .expect("row kept");
        assert!(session.origins().is_empty(), "no origins after migration");
        assert_eq!(session.jar.len(), 1);
        assert_eq!(session.headers().len(), 1);
        // With no origins, the header goes nowhere.
        assert!(!session.sends_credentials_to("https", "app.example", 443));
        let pw = teapot_core::session::SecretName::new("password").expect("n");
        assert_eq!(
            sessions::secret(&conn, &alice, &pw)
                .expect("secret")
                .map(|s| s.expose_secret().to_owned()),
            Some("pw!".to_owned())
        );
        let origins: String = conn
            .query_row("SELECT origins FROM sessions", [], |r| r.get(0))
            .expect("origins");
        assert_eq!(origins, "[]");
        assert!(
            conn.execute("UPDATE sessions SET origins = 'not json'", [])
                .is_err(),
            "origins holds JSON"
        );
        let operation: Option<String> = conn
            .query_row("SELECT operation FROM sitemap_nodes", [], |r| r.get(0))
            .expect("operation");
        assert_eq!(operation, None);
        conn.execute("UPDATE sitemap_nodes SET operation = 'GetOrder'", [])
            .expect("operation is writable");
    }
    drop(acquired);
    drop(open_read(&dir).expect("read-only open passes the schema check"));
    let report = verify(&dir, &VerifyOptions::default(), &mut |_| {}).expect("verify");
    assert!(report.is_clean(), "{report:?}");
}
