//! Sessions in the store: round trip, no value in config.toml, owner-only
//! files, bounds, and value-free errors.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use teapot_core::cookie::CookieRequest;
use teapot_core::session::{LoggedOutRule, MacroName};
use time::Duration;
use time::macros::datetime;

use super::*;
use crate::config::Config;
use crate::config::sessions::Sessions;
use crate::open::open_write;
use crate::project::ProjectDir;

const MARKER: &str = "MARKER-c0ffee-9b1d";
const T0: OffsetDateTime = datetime!(2026-04-01 9:30 UTC);

fn name(n: &str) -> SessionName {
    SessionName::new(n).expect("name")
}

/// A session with a value of every kind holding the marker.
fn full_session() -> Session {
    let mut s = Session::new(name("alice"), T0);
    let request = CookieRequest::new("https", b"app.example", b"/account/home").expect("request");
    for line in [
        format!("sid={MARKER}-sid; Path=/; Secure; HttpOnly; SameSite=Lax"),
        format!("pref={MARKER}-pref; Domain=App.Example; Max-Age=3600"),
        "theme=dark; Domain=app.example; Expires=Wed, 09 Jun 2027 10:18:14 GMT".to_owned(),
        "lonely".to_owned(),
    ] {
        let _ = s.jar.set_cookie(line.as_bytes(), &request, T0);
    }
    s.set_header(
        ExtraHeader::new("Authorization", Secret::new(format!("Bearer {MARKER}-hdr")))
            .expect("header"),
    )
    .expect("set");
    s.set_header(ExtraHeader::new("X-Api-Key", Secret::new("k")).expect("header"))
        .expect("set");
    s.csrf
        .set(
            "csrf_token",
            CsrfToken {
                value: Secret::new(format!("{MARKER}-csrf")),
                source: "form:csrf_token".to_owned(),
                seen_at: T0 + Duration::seconds(3),
                url: "https://app.example/profile".to_owned(),
                spent: true,
            },
        )
        .expect("csrf");
    s.state = SessionState::paused("logged out again after a login", vec![FlowId(7), FlowId(9)])
        .expect("paused");
    s.login_generation = 3;
    s.set_origins(vec![
        teapot_core::session::OriginPattern::parse("https://app.example").expect("origin"),
        teapot_core::session::OriginPattern::parse("http://*.api.example.test:8080")
            .expect("origin"),
    ])
    .expect("origins");
    s.updated_at = T0 + Duration::seconds(5);
    s.last_used_at = Some(T0 + Duration::seconds(4));
    s.login = Some(MacroName::new("login-alice").expect("macro"));
    s.logged_out = Some(LoggedOutRule::new("status:401").expect("rule"));
    s
}

fn project(root: &Path) -> (ProjectDir, crate::project::Acquired, Connection) {
    let dir = ProjectDir::new(root);
    let acquired = dir.acquire("test").expect("acquire");
    let conn = open_write(&dir, &acquired.lock).expect("open");
    (dir, acquired, conn)
}

#[test]
fn a_session_round_trips_through_the_store_and_the_config() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (dir, _lock, mut conn) = project(tmp.path());
    let session = full_session();
    assert_eq!(session.jar.len(), 4, "the fixture stored its cookies");

    create(&mut conn, &session).expect("create");
    assert!(matches!(
        create(&mut conn, &session),
        Err(SessionStoreError::Exists(_))
    ));
    let mut config = Config::load(&dir.config_path()).expect("config");
    let mut declared: Sessions = config.section().expect("section");
    declared.declare(&session);
    config.set_section(&declared).expect("set");
    config.save().expect("save");

    // Back: live state from project.db, declared part from config.toml.
    let mut back = load(&conn, &session.name).expect("load").expect("row");
    assert_eq!(back.login, None);
    let config = Config::load(&dir.config_path()).expect("reload");
    let header_names = config
        .section::<Sessions>()
        .expect("section")
        .apply_to(&mut back)
        .expect("apply");
    assert_eq!(header_names, ["Authorization", "X-Api-Key"]);
    assert_eq!(back, session);

    // Saving changes is an update, and the jar keeps working after load.
    let request = CookieRequest::new("https", b"app.example", b"/account/x").expect("request");
    let header = back.jar.cookie_header_for(&request, T0).expect("cookies");
    assert!(
        header
            .expose_secret()
            .contains(&format!("sid={MARKER}-sid"))
    );
    back.state = SessionState::Active;
    save(&mut conn, &back).expect("save");
    let again = load(&conn, &back.name).expect("load").expect("row");
    assert_eq!(again.state, SessionState::Active);
    assert_eq!(again.jar, back.jar, "access times saved");

    let listed = list(&conn).expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].headers, ["Authorization", "X-Api-Key"]);
    assert_eq!(listed[0].origins, back.origins());
    let stored: String = conn
        .query_row(
            "SELECT origins FROM sessions WHERE name = 'alice'",
            [],
            |r| r.get(0),
        )
        .expect("origins column");
    assert_eq!(
        stored,
        r#"["https://app.example","http://*.api.example.test:8080"]"#
    );
    assert_eq!(listed[0].cookies, back.jar.len());
    assert!(!format!("{listed:?}").contains(MARKER));
    assert!(load(&conn, &name("nobody")).expect("load").is_none());
}

#[test]
fn loading_an_old_session_drops_only_unsafe_cookie_scopes_and_wildcards() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (_dir, _lock, mut conn) = project(tmp.path());
    let mut session = Session::new(name("alice"), T0);
    for (cookie, host) in [
        ("host=1", "co.uk"),
        ("safe=1; Domain=example.com", "app.example.com"),
        ("parent=1; Domain=amazonaws.com", "service.amazonaws.com"),
    ] {
        let request = CookieRequest::new("https", host.as_bytes(), b"/").expect("request");
        session
            .jar
            .set_cookie(cookie.as_bytes(), &request, T0)
            .expect("cookie");
    }
    create(&mut conn, &session).expect("create");

    let mut rows: Vec<CookieRow> =
        serde_json::from_str(&encode(&session).expect("encode").jar).expect("decode jar rows");
    rows[1].setting_host = None;
    for (name, domain, setting_host) in [
        ("icann", "co.uk", None),
        ("private", "github.io", None),
        ("unknown", "site.unlisted", None),
        ("ambiguous", "amazonaws.com", None),
        (
            "untrusted",
            "amazonaws.com",
            Some("tenant.s3.amazonaws.com"),
        ),
    ] {
        rows.push(CookieRow {
            name: name.to_owned(),
            domain: domain.to_owned(),
            setting_host: setting_host.map(str::to_owned),
            ..rows[1].clone()
        });
    }
    let origins = r#"["https://*.co.uk","https://*.github.io","https://*.site.unlisted","https://co.uk","https://host.site.unlisted","https://*.example.com"]"#;
    conn.execute(
        "UPDATE sessions SET jar = ?1, origins = ?2",
        [json(&rows).expect("legacy jar").as_str(), origins],
    )
    .expect("store legacy session");

    let back = load(&conn, &session.name).expect("load").expect("row");
    let cookies: Vec<_> = back.jar.iter().map(|cookie| cookie.name.as_str()).collect();
    assert_eq!(cookies, ["host", "safe", "parent"]);
    let origins: Vec<_> = back.origins().iter().map(ToString::to_string).collect();
    assert_eq!(
        origins,
        [
            "https://co.uk",
            "https://host.site.unlisted",
            "https://*.example.com"
        ]
    );
    assert!(!back.sends_credentials_to("https", "sibling.co.uk", 443));

    save(&mut conn, &back).expect("save filtered session");
    let reloaded = load(&conn, &session.name).expect("reload").expect("row");
    assert_eq!(back, reloaded);
}

#[test]
fn config_toml_never_holds_a_value_and_project_db_files_are_owner_only() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (dir, _lock, mut conn) = project(tmp.path());
    let session = full_session();
    save(&mut conn, &session).expect("save");
    set_secret(
        &mut conn,
        &session.name,
        &SecretName::new("password").expect("secret name"),
        &Secret::new(format!("{MARKER}-pw")),
        T0,
    )
    .expect("secret");
    let mut config = Config::load(&dir.config_path()).expect("config");
    let mut declared: Sessions = config.section().expect("section");
    declared.declare(&session);
    config.set_section(&declared).expect("set");
    config.save().expect("save");

    let text = fs::read_to_string(dir.config_path()).expect("read config");
    assert!(text.contains("[sessions.alice]"), "{text}");
    assert!(text.contains("Authorization"), "header names are declared");
    assert!(
        !text.contains(MARKER),
        "a value reached config.toml:\n{text}"
    );

    // The values are in project.db (stored whole) ...
    let pw = secret(
        &conn,
        &session.name,
        &SecretName::new("password").expect("secret name"),
    )
    .expect("read")
    .expect("present");
    assert_eq!(pw.expose_secret(), format!("{MARKER}-pw"));

    // ... and every file under .teapot that holds a value is owner-only,
    // in owner-only directories; so is every other file there.
    let mut holding = Vec::new();
    walk(dir.store(), &mut |path, is_dir| {
        let mode = fs::metadata(path).expect("meta").permissions().mode() & 0o777;
        if is_dir {
            assert_eq!(mode, 0o700, "{}", path.display());
            return;
        }
        assert_eq!(mode, 0o600, "{}", path.display());
        let bytes = fs::read(path).expect("read");
        if bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()) {
            holding.push(path.to_owned());
        }
    });
    assert!(!holding.is_empty(), "the values were written somewhere");
    for path in &holding {
        let file = path
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or_default();
        assert!(
            file.starts_with("project.db"),
            "a value in {}",
            path.display()
        );
    }
}

fn walk(dir: &Path, visit: &mut dyn FnMut(&Path, bool)) {
    visit(dir, true);
    for entry in fs::read_dir(dir).expect("read dir") {
        let entry = entry.expect("entry");
        let path = entry.path();
        if entry.file_type().expect("type").is_dir() {
            walk(&path, visit);
        } else {
            visit(&path, false);
        }
    }
}

#[test]
fn secrets_bounds_and_cascade() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (_dir, _lock, mut conn) = project(tmp.path());
    let alice = name("alice");
    let pw = SecretName::new("password").expect("n");
    assert!(matches!(
        set_secret(&mut conn, &alice, &pw, &Secret::new("x"), T0),
        Err(SessionStoreError::NotFound(_))
    ));
    create(&mut conn, &Session::new(alice.clone(), T0)).expect("create");
    set_secret(&mut conn, &alice, &pw, &Secret::new("one"), T0).expect("set");
    set_secret(&mut conn, &alice, &pw, &Secret::new("two"), T0).expect("replace");
    assert_eq!(
        secret(&conn, &alice, &pw)
            .expect("read")
            .map(|s| s.expose_secret().to_owned()),
        Some("two".to_owned())
    );
    for i in 1..MAX_SECRETS {
        set_secret(
            &mut conn,
            &alice,
            &SecretName::new(&format!("s{i}")).expect("n"),
            &Secret::new("v"),
            T0,
        )
        .expect("fits");
    }
    assert!(matches!(
        set_secret(
            &mut conn,
            &alice,
            &SecretName::new("extra").expect("n"),
            &Secret::new("v"),
            T0
        ),
        Err(SessionStoreError::TooManySecrets)
    ));
    assert!(matches!(
        set_secret(
            &mut conn,
            &alice,
            &pw,
            &Secret::new("x".repeat(MAX_SECRET_LEN + 1)),
            T0
        ),
        Err(SessionStoreError::SecretTooLong)
    ));
    assert_eq!(
        secret_names(&conn, &alice).expect("names").len(),
        MAX_SECRETS
    );
    assert!(remove_secret(&conn, &alice, &pw).expect("remove"));
    assert!(remove(&mut conn, &alice).expect("remove session"));
    assert!(!remove(&mut conn, &alice).expect("twice"));
    let left: i64 = conn
        .query_row("SELECT count(*) FROM session_secrets", [], |r| r.get(0))
        .expect("count");
    assert_eq!(left, 0);
    // `anon` has no row: the table refuses it even past the type.
    assert!(
        conn.execute(
            "INSERT INTO sessions (name, created_at, updated_at) VALUES ('anon', 0, 0)",
            []
        )
        .is_err()
    );
}

#[test]
fn sessions_per_project_are_bounded() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (_dir, _lock, mut conn) = project(tmp.path());
    for i in 0..MAX_SESSIONS {
        create(&mut conn, &Session::new(name(&format!("s{i}")), T0)).expect("fits");
    }
    assert!(matches!(
        create(&mut conn, &Session::new(name("over"), T0)),
        Err(SessionStoreError::TooManySessions)
    ));
    assert!(matches!(
        save(&mut conn, &Session::new(name("over"), T0)),
        Err(SessionStoreError::TooManySessions)
    ));
    // Updating an existing one is fine.
    save(&mut conn, &Session::new(name("s0"), T0)).expect("update");
}

#[test]
fn a_corrupt_row_is_an_error_that_quotes_no_value() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (_dir, _lock, mut conn) = project(tmp.path());
    let session = full_session();
    save(&mut conn, &session).expect("save");
    for (column, text) in [
        // Valid JSON of the wrong shape, holding the marker.
        (
            "jar",
            format!("[{{\"name\":\"a\",\"value\":{{\"x\":\"{MARKER}\"}}}}]"),
        ),
        ("headers", format!("[[\"Bad Name\",\"{MARKER}\"]]")),
        // A hand-edited row cannot widen where credentials go.
        ("origins", "[\"https://*.com\"]".to_owned()),
        ("origins", "[\"*\"]".to_owned()),
        ("origins", format!("[\"https://{MARKER}.example/x\"]")),
        ("headers", format!("[[\"X-A\",\"{MARKER}\\r\\n\"]]")),
        (
            "csrf",
            format!("{{\"t\":{{\"value\":\"{MARKER}\",\"source\":1,\"seen_at\":0}}}}"),
        ),
        (
            "jar",
            format!(
                "[{{\"name\":\"a\",\"value\":\"{MARKER}\",\"domain\":\"\",\"host_only\":true,\"path\":\"/\",\"expires\":null,\"secure\":false,\"http_only\":false,\"same_site\":\"lax\",\"created_at\":0,\"last_access_at\":0}}]"
            ),
        ),
    ] {
        conn.execute(&format!("UPDATE sessions SET {column} = ?1"), [&text])
            .expect("tamper");
        let err = load(&conn, &session.name).expect_err(column);
        let shown = format!("{err} {err:?}");
        assert!(matches!(err, SessionStoreError::Corrupt { .. }), "{shown}");
        assert!(!shown.contains(MARKER), "{shown}");
        save(&mut conn, &session).expect("restore");
    }
}

/// bn-20g8: a write from outside the engine is a new life of the row: its
/// login generation moves past both the stored one and the caller's, even
/// when the credentials are byte for byte the same.
#[test]
fn a_write_behind_copy_lands_only_on_the_life_it_was_taken_from() {
    // bn-20g8 round 5: the engine's queued copy of a row must never put the
    // old life back after a capture, an import or a re-creation.
    let tmp = tempfile::tempdir().expect("tempdir");
    let (_dir, _lock, mut conn) = project(tmp.path());
    let session = full_session();
    save(&mut conn, &session).expect("save");
    let copy = load(&conn, &session.name).expect("load").expect("row");
    let life = RowLife::of(&copy);

    // The same life: both write kinds land.
    assert!(save_behind(&mut conn, &copy, false).expect("whole"));
    assert!(
        update_behind(&mut conn, &copy.name, life, |row| row.last_used_at = None).expect("learned")
    );

    // A new life written from outside: the old copy is refused, whole or learned.
    let generation = save_new_life(&mut conn, &copy).expect("new life");
    assert!(!save_behind(&mut conn, &copy, false).expect("whole"));
    assert!(!save_behind(&mut conn, &copy, true).expect("whole, create"));
    let mut touched = false;
    assert!(!update_behind(&mut conn, &copy.name, life, |_| touched = true).expect("learned"));
    assert!(!touched, "the edit never runs on another life");
    assert_eq!(
        load(&conn, &session.name)
            .expect("load")
            .expect("row")
            .login_generation,
        generation
    );

    // Removed and re-created (a fresh created_at), even at a lower
    // generation than the copy: another life, refused.
    remove(&mut conn, &session.name).expect("remove");
    let mut again = session.clone();
    again.created_at = session.created_at + Duration::seconds(1);
    again.login_generation = 0;
    save(&mut conn, &again).expect("re-create");
    let mut ahead = copy.clone();
    ahead.login_generation = 99;
    assert!(!save_behind(&mut conn, &ahead, true).expect("whole"));
    assert!(!update_behind(&mut conn, &ahead.name, RowLife::of(&ahead), |_| ()).expect("learned"));
    assert_eq!(load(&conn, &session.name).expect("load").expect("row"), {
        let mut stored = again.clone();
        stored.login = None;
        stored.logged_out = None;
        stored.probe = None;
        stored
    });

    // Gone: nothing written, and a create inserts.
    remove(&mut conn, &session.name).expect("remove");
    assert!(!update_behind(&mut conn, &copy.name, life, |_| ()).expect("learned"));
    assert!(!save_behind(&mut conn, &copy, false).expect("whole"));
    assert!(save_behind(&mut conn, &copy, true).expect("create"));
}

#[test]
fn a_new_life_write_moves_the_login_generation_past_both_sides() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (_dir, _lock, mut conn) = project(tmp.path());
    let mut session = full_session();
    session.login_generation = 4;
    save(&mut conn, &session).expect("save");

    // The same bytes, from a caller that built the session afresh (generation 0).
    let mut afresh = session.clone();
    afresh.login_generation = 0;
    assert_eq!(save_new_life(&mut conn, &afresh).expect("new life"), 5);
    assert_eq!(
        load(&conn, &session.name)
            .expect("load")
            .expect("row")
            .login_generation,
        5
    );

    // A caller ahead of the row wins, plus one.
    afresh.login_generation = 9;
    assert_eq!(save_new_life(&mut conn, &afresh).expect("new life"), 10);

    // No row yet: the first life is the caller's generation plus one.
    let mut new = full_session();
    new.name = name("bob");
    new.login_generation = 0;
    assert_eq!(save_new_life(&mut conn, &new).expect("insert"), 1);
}
