//! bn-1yqm: `sessions capture --replace` against the state where the
//! session is written (reviews th-30yu3f, th-171e4p). A context runs a
//! change in the windows a concurrent writer has: when the command's
//! mutation starts (after its reads), and after its `config.toml` check and
//! write, before its database write. The proof made at the write still
//! refuses, and a declaration writer waits for the capture to finish.

use std::path::Path;
use std::sync::Mutex;

use teapot_core::flow::{
    Annotations, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Response, Scheme, StatusLine, Timing, WireBytes,
};
use teapot_core::session::{
    CsrfToken, ExtraHeader, OriginPattern, Secret, SecretName, Session, SessionName,
};
use teapot_store::open;
use teapot_store::project::ProjectDir;
use teapot_store::sessions as store;

use super::*;
use crate::commands::flows::tests::{Project, block_on};
use crate::commands::projects::ProjectCtx;

/// The removed value: `next=%2Fredeem%2Fabc123x`.
const VALUE: &str = "/redeem/abc123x";

/// What [`Racing`] runs in a window.
type Hook = Box<dyn FnOnce(&Offline) + Send>;

/// An offline context that runs `start` once when the command's mutation
/// starts (after every read the command made, before its `config.toml`
/// check), and `at_write` once at its first database write (after its
/// `config.toml` check and write, under the lock it holds for both).
struct Racing {
    offline: Offline,
    start: Mutex<Option<Hook>>,
    at_write: Mutex<Option<Hook>>,
}

impl ProjectCtx for Racing {
    fn explicit(&self) -> Option<&Path> {
        self.offline.explicit()
    }
}

impl SessionHost for Racing {
    fn mutate<R: Send + 'static>(
        &self,
        mutation: impl FnOnce(&Self) -> Result<R, CommandError> + Send + 'static,
    ) -> impl Future<Output = Result<R, CommandError>> + Send {
        let start = self.start.lock().expect("lock").take();
        if let Some(start) = start {
            start(&self.offline);
        }
        std::future::ready(mutation(self))
    }

    fn write<R: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Connection) -> R + Send + 'static,
    ) -> Result<R, CommandError> {
        let at_write = self.at_write.lock().expect("lock").take();
        if let Some(at_write) = at_write {
            at_write(&self.offline);
        }
        SessionHost::write(&self.offline, job)
    }
}

/// A stored `GET /login?user=alice&password=pw-plain-7&next=...` to
/// `http://app.example.test`, answered `302` with a session cookie.
fn login_flow(next: &str) -> Flow {
    let at = time::macros::datetime!(2026-11-21 10:00:00 UTC);
    let mut request_headers = Headers::new();
    request_headers.push(b"host".to_vec(), b"app.example.test".to_vec());
    let mut response_headers = Headers::new();
    response_headers.push(b"set-cookie".to_vec(), b"sid=sess-race-1; Path=/".to_vec());
    response_headers.push(b"location".to_vec(), b"/home".to_vec());
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(0),
        state: FlowState::Complete,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Originated,
        destination: Some(Destination {
            scheme: Scheme::Http,
            host: "app.example.test".to_owned(),
            port: 80,
        }),
        connection: ConnectionFacts::default(),
        request: Request {
            line: Some(RequestLine {
                method: WireBytes(b"GET".to_vec()),
                target: WireBytes(
                    format!("/login?user=alice&password=pw-plain-7&next={next}").into_bytes(),
                ),
                version: HttpVersion::Http11,
            }),
            headers: request_headers,
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: Timing::starting(at),
        },
        request_sent: None,
        response: Some(Response {
            line: Some(StatusLine {
                version: HttpVersion::Http11,
                status: 302,
                reason: WireBytes(b"Found".to_vec()),
            }),
            headers: response_headers,
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: Timing::starting(at),
        }),
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}

/// A project holding the login flow and a session `kept` bound to its
/// origin, shaped by `shape`, with no engine on it.
fn project(shape: impl FnOnce(&mut Session)) -> (tempfile::TempDir, Offline) {
    project_with("%2Fredeem%2Fabc123x", shape)
}

/// [`project`] with the login sending `next=<next>` (as sent).
fn project_with(next: &str, shape: impl FnOnce(&mut Session)) -> (tempfile::TempDir, Offline) {
    let p = Project::new();
    p.store(&login_flow(next));
    let tmp = p.release();
    let offline = Offline::new(Some(tmp.path().to_owned()));
    let name = SessionName::new("kept").expect("name");
    let mut session = Session::new(name, time::macros::datetime!(2026-11-21 09:00:00 UTC));
    session
        .set_origins(vec![
            OriginPattern::parse("http://app.example.test").expect("origin"),
        ])
        .expect("origins");
    shape(&mut session);
    SessionHost::write(&offline, move |conn| store::create(conn, &session))
        .expect("write")
        .expect("create");
    (tmp, offline)
}

/// Sets secret `name` of `kept` to `value`, as another command would.
fn set_secret(ctx: &Offline, name: &str, value: &str) {
    let name = SecretName::new(name).expect("secret name");
    let value = Secret::new(value);
    let session = SessionName::new("kept").expect("name");
    let now = time::macros::datetime!(2026-11-21 09:30:00 UTC);
    SessionHost::write(ctx, move |conn| {
        store::set_secret(conn, &session, &name, &value, now)
    })
    .expect("write")
    .expect("set");
}

/// Declares `identity` for `kept` in `config.toml`, as `sessions set
/// --identity` would.
fn set_identity(ctx: &Offline, identity: &str) {
    edit_declarations(ctx, |sessions| {
        sessions
            .named
            .entry("kept".to_owned())
            .or_default()
            .identity = vec![identity.to_owned()];
        ((), true)
    })
    .expect("declared");
}

/// Everything the capture could write: the session row, its secrets,
/// `config.toml` and whether a macro exists.
fn state(root: &Path) -> (String, Vec<(String, String)>, String, bool) {
    let dir = ProjectDir::new(root);
    let conn = open::open_read(&dir).expect("reader");
    let name = SessionName::new("kept").expect("name");
    let session = store::load(&conn, &name).expect("load").expect("row");
    let secrets = store::secret_names(&conn, &name)
        .expect("names")
        .into_iter()
        .map(|n| {
            let v = store::secret(&conn, &name, &n)
                .expect("secret")
                .expect("value");
            (n.to_string(), v.expose_secret().to_owned())
        })
        .collect();
    let config = std::fs::read_to_string(root.join(".teapot/config.toml")).unwrap_or_default();
    let mac = root.join(".teapot/macros/login-kept.toml").exists();
    (format!("{session:?}"), secrets, config, mac)
}

/// `sessions capture kept --from 1 --replace` through `ctx`.
fn capture(ctx: &Racing) -> Result<Reply<SessionCaptured>, CommandError> {
    let args = SessionsCaptureArgs {
        name: "kept".to_owned(),
        from: Some("1".to_owned()),
        replace: true,
        ..SessionsCaptureArgs::default()
    };
    block_on(async {
        let written = written(&ctx.offline).await?;
        from_flow(ctx, &written, &args).await
    })
}

fn racing(offline: Offline, start: impl FnOnce(&Offline) + Send + 'static) -> Racing {
    Racing {
        offline,
        start: Mutex::new(Some(Box::new(start))),
        at_write: Mutex::new(None),
    }
}

fn racing_at_write(offline: Offline, at_write: impl FnOnce(&Offline) + Send + 'static) -> Racing {
    Racing {
        offline,
        start: Mutex::new(None),
        at_write: Mutex::new(Some(Box::new(at_write))),
    }
}

/// The refusal names `kind` and no value.
fn refused(result: Result<Reply<SessionCaptured>, CommandError>, kind: &str) {
    let Err(err) = result else {
        panic!("{kind}: captured")
    };
    let text = format!("{err:?}");
    assert!(text.contains("login-not-capturable"), "{kind}: {text}");
    assert!(text.contains(&format!("in a {kind}")), "{kind}: {text}");
    assert!(!text.contains("abc123x"), "{kind}: {text}");
}

/// Review th-30yu3f: a secret of the session inserted, or one updated, to
/// the removed value after the command checked and wrote `config.toml` and
/// before its database write refuses the capture at that write; nothing the
/// capture writes is left (the row, the secrets but the one the other
/// writer set, the macro), and the declaration it wrote is put back.
#[test]
fn a_secret_set_between_the_reads_and_the_write_refuses_the_capture() {
    for (case, old) in [("insert", None), ("update", Some("late"))] {
        let (tmp, offline) = project(|_| {});
        if let Some(old) = old {
            set_secret(&offline, old, "/other/zz99");
        }
        let root = tmp.path().to_owned();
        let before = state(&root);
        let after_race = std::sync::Arc::new(Mutex::new(None));
        let seen = after_race.clone();
        let ctx = racing_at_write(offline, move |ctx| {
            set_secret(ctx, "late", VALUE);
            let root = ctx.explicit().expect("root").to_owned();
            *seen.lock().expect("lock") = Some(state(&root));
        });
        refused(capture(&ctx), "secret");
        let (row, secrets, declared, mac) =
            after_race.lock().expect("lock").clone().expect("raced");
        assert!(declared.contains("login-kept"), "{case}: not yet declared");
        assert_eq!(
            state(&root),
            (row, secrets, before.2, mac),
            "{case}: the capture wrote"
        );
    }
}

/// Review th-30yu3f: `config.toml` changed by hand (no lock) after the
/// capture wrote it, then a failure: the file is left as the other writer
/// left it, not put back over its change, and the capture refuses.
#[test]
fn a_failure_after_another_config_change_leaves_that_change() {
    let (tmp, offline) = project(|_| {});
    let root = tmp.path().to_owned();
    let edited = std::sync::Arc::new(Mutex::new(String::new()));
    let seen = edited.clone();
    let ctx = racing_at_write(offline, move |ctx| {
        let root = ctx.explicit().expect("root").to_owned();
        let path = root.join(".teapot/config.toml");
        let text = std::fs::read_to_string(&path).expect("declared") + "# by hand\n";
        std::fs::write(&path, &text).expect("edit");
        *seen.lock().expect("lock") = text;
        set_secret(ctx, "late", VALUE);
    });
    let Err(err) = capture(&ctx) else {
        panic!("captured")
    };
    let text = format!("{err:?}");
    assert!(text.contains("config-changed"), "{text}");
    assert!(!text.contains("abc123x"), "{text}");
    let (_, _, config, mac) = state(&root);
    assert_eq!(
        config,
        *edited.lock().expect("lock"),
        "put back over the edit"
    );
    assert!(!mac, "a macro was written");
}

/// Review th-30yu3f: `sessions set --identity` with the removed value, run
/// after the capture checked and wrote `config.toml` and before its
/// database write, waits on the project's config lock until the capture is
/// done; it then writes over the capture's declaration (keeping it), never
/// under the capture's check.
#[test]
fn an_identity_writer_in_the_window_waits_for_the_capture() {
    let (tmp, offline) = project(|_| {});
    let root = tmp.path().to_owned();
    let writer = std::sync::Arc::new(Mutex::new(None));
    let handle = writer.clone();
    let ctx = racing_at_write(offline, move |ctx| {
        let other = Offline::new(ctx.explicit().map(Path::to_owned));
        let thread = std::thread::spawn(move || set_identity(&other, VALUE));
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!thread.is_finished(), "the writer did not wait");
        *handle.lock().expect("lock") = Some(thread);
    });
    let reply = capture(&ctx);
    assert!(reply.is_ok(), "{:?}", reply.err());
    let thread = writer.lock().expect("lock").take().expect("raced");
    thread.join().expect("writer");
    let (_, _, config, mac) = state(&root);
    assert!(mac, "no macro");
    assert!(
        config.contains("login-kept"),
        "the writer lost the capture's write: {config}"
    );
    assert!(config.contains(VALUE), "{config}");
}

/// Review th-30yu3f: an identity declared to the removed value after the
/// command's reads and before its mutation refuses the capture: the
/// declaration is checked as read again under the lock; nothing is
/// written.
#[test]
fn an_identity_declared_between_the_reads_and_the_write_refuses_the_capture() {
    let (tmp, offline) = project(|_| {});
    let root = tmp.path().to_owned();
    let after_race = std::sync::Arc::new(Mutex::new(None));
    let seen = after_race.clone();
    let ctx = racing(offline, move |ctx| {
        set_identity(ctx, VALUE);
        let root = ctx.explicit().expect("root").to_owned();
        *seen.lock().expect("lock") = Some(state(&root));
    });
    refused(capture(&ctx), "declaration");
    let expected = after_race.lock().expect("lock").clone().expect("raced");
    assert_eq!(state(&root), expected, "the capture wrote");
}

/// Review th-171e4p: a CSRF token the replaced session keeps, whose source
/// page (what a send fetches for a fresh value) holds the removed value,
/// refuses the capture; nothing is written.
#[test]
fn a_kept_csrf_source_url_holding_the_value_refuses_the_capture() {
    let (tmp, offline) = project(|session| {
        session
            .csrf
            .set(
                "csrf_token",
                CsrfToken {
                    value: Secret::new("csrf-0001-7f3a9c"),
                    source: "form:csrf_token".to_owned(),
                    seen_at: time::macros::datetime!(2026-11-21 09:00:00 UTC),
                    url: format!("http://app.example.test{VALUE}"),
                    spent: false,
                },
            )
            .expect("token");
    });
    let root = tmp.path().to_owned();
    let before = state(&root);
    let ctx = racing(offline, |_| {});
    refused(capture(&ctx), "CSRF token");
    assert_eq!(state(&root), before, "the capture wrote");
}

/// Unrelated changes in the same window: a secret and an identity that hold
/// no removed value. The capture is made.
#[test]
fn an_unrelated_change_in_the_window_is_captured() {
    let (tmp, offline) = project(|_| {});
    let ctx = racing(offline, |ctx| {
        set_secret(ctx, "late", "/other/zz99");
        set_identity(ctx, "alice");
    });
    let reply = capture(&ctx);
    assert!(reply.is_ok(), "{:?}", reply.err());
    let (_, secrets, config, mac) = state(tmp.path());
    assert!(mac, "no macro");
    assert!(secrets.iter().any(|(n, _)| n == "late"), "{secrets:?}");
    assert!(config.contains("alice"), "{config}");
}

/// Review th-30yu3f: `config.toml` changed outside teapot's lock (by hand)
/// during the capture, with nothing else wrong. The session and macro are
/// written, and then the capture, still under its lock, finds the file is
/// not what it saved: it reports `config-changed` (no value), and leaves
/// the other writer's bytes as they are.
#[test]
fn a_config_change_outside_the_lock_during_the_capture_is_reported() {
    let (tmp, offline) = project(|_| {});
    let root = tmp.path().to_owned();
    let edited = std::sync::Arc::new(Mutex::new(String::new()));
    let seen = edited.clone();
    let ctx = racing_at_write(offline, move |ctx| {
        let root = ctx.explicit().expect("root").to_owned();
        let path = root.join(".teapot/config.toml");
        let text = std::fs::read_to_string(&path).expect("declared") + "# by hand\n";
        std::fs::write(&path, &text).expect("edit");
        *seen.lock().expect("lock") = text;
    });
    let Err(err) = capture(&ctx) else {
        panic!("reported success")
    };
    let text = format!("{err:?}");
    assert!(text.contains("config-changed"), "{text}");
    assert!(text.contains("changed during the capture"), "{text}");
    assert!(!text.contains("abc123x"), "{text}");
    let (_, _, config, mac) = state(&root);
    assert_eq!(
        config,
        *edited.lock().expect("lock"),
        "the edit was not kept"
    );
    assert!(mac, "the macro is written");
}

/// A removed value that fits a secret name (`next=redeem-abc123x`).
const NAME_VALUE: &str = "redeem-abc123x";

/// A CSRF token of the replaced session, as `kept` would keep it.
fn token(source: &str, url: &str) -> CsrfToken {
    CsrfToken {
        value: Secret::new("csrf-0001-7f3a9c"),
        source: source.to_owned(),
        seen_at: time::macros::datetime!(2026-11-21 09:00:00 UTC),
        url: url.to_owned(),
        spent: false,
    }
}

/// Review th-3inyd0: the proof scans everything the session persists as it
/// is persisted (the whole row, every secret row's name and value, the
/// declaration), not a list of fields. A removed value as a CSRF token's
/// key, in its source (`form:<value>`, or the raw value), or as the NAME
/// of a secret the replaced session keeps refuses the capture, and nothing
/// is written.
#[test]
fn a_removed_value_anywhere_the_session_persists_refuses_the_capture() {
    type Shape = Box<dyn FnOnce(&mut Session)>;
    let cases: Vec<(&str, &str, Shape, &str)> = vec![
        (
            "CSRF key",
            "%2Fredeem%2Fabc123x",
            Box::new(|s: &mut Session| {
                s.csrf
                    .set(VALUE, token("form:csrf_token", "http://app.example.test/"))
                    .expect("token");
            }),
            "CSRF token",
        ),
        (
            "CSRF source form:<value>",
            NAME_VALUE,
            Box::new(|s: &mut Session| {
                s.csrf
                    .set(
                        "csrf_token",
                        token(&format!("form:{NAME_VALUE}"), "http://app.example.test/"),
                    )
                    .expect("token");
            }),
            "CSRF token",
        ),
        (
            "raw CSRF source",
            "%2Fredeem%2Fabc123x",
            Box::new(|s: &mut Session| {
                s.csrf
                    .set("csrf_token", token(VALUE, "http://app.example.test/"))
                    .expect("token");
            }),
            "CSRF token",
        ),
    ];
    for (case, next, shape, kind) in cases {
        let (tmp, offline) = project_with(next, shape);
        let root = tmp.path().to_owned();
        let before = state(&root);
        refused(capture(&racing(offline, |_| {})), kind);
        assert_eq!(state(&root), before, "{case}: the capture wrote");
    }
    // A secret the replaced session keeps, named the removed value.
    let (tmp, offline) = project_with(NAME_VALUE, |_| {});
    set_secret(&offline, NAME_VALUE, "unrelated-1");
    let root = tmp.path().to_owned();
    let before = state(&root);
    refused(capture(&racing(offline, |_| {})), "secret name");
    assert_eq!(state(&root), before, "secret name: the capture wrote");
}

/// Review th-3inyd0: a secret NAMED the removed value inserted after the
/// capture's config check and before its database write is read where the
/// session is written, and refuses the capture; nothing the capture writes
/// is left.
#[test]
fn a_secret_named_the_value_inserted_in_the_window_refuses_the_capture() {
    let (tmp, offline) = project_with(NAME_VALUE, |_| {});
    let root = tmp.path().to_owned();
    let before = state(&root);
    let after_race = std::sync::Arc::new(Mutex::new(None));
    let seen = after_race.clone();
    let ctx = racing_at_write(offline, move |ctx| {
        set_secret(ctx, NAME_VALUE, "unrelated-1");
        let root = ctx.explicit().expect("root").to_owned();
        *seen.lock().expect("lock") = Some(state(&root));
    });
    refused(capture(&ctx), "secret name");
    let (row, secrets, _, mac) = after_race.lock().expect("lock").clone().expect("raced");
    assert_eq!(
        state(&root),
        (row, secrets, before.2, mac),
        "the capture wrote"
    );
}

/// The control for th-3inyd0: unrelated CSRF keys, sources and secret
/// names are captured.
#[test]
fn unrelated_persisted_state_is_captured() {
    let (tmp, offline) = project_with(NAME_VALUE, |s| {
        s.csrf
            .set(
                "csrf_token",
                token("form:csrf_token", "http://app.example.test/form"),
            )
            .expect("token");
    });
    set_secret(&offline, "api-key", "unrelated-1");
    let reply = capture(&racing(offline, |_| {}));
    assert!(reply.is_ok(), "{:?}", reply.err());
    let (_, secrets, _, mac) = state(tmp.path());
    assert!(mac, "no macro");
    assert!(secrets.iter().any(|(n, _)| n == "api-key"), "{secrets:?}");
}

/// Declares `edit` for `kept` in `config.toml`, as a `sessions set` would.
fn declare(ctx: &Offline, edit: impl FnOnce(&mut teapot_store::config::sessions::Declared)) {
    edit_declarations(ctx, |sessions| {
        edit(sessions.named.entry("kept".to_owned()).or_default());
        ((), true)
    })
    .expect("declared");
}

/// The capture through a plain offline context refuses, naming no part of
/// the removed value (`secret`), and changes nothing.
fn refused_unchanged(case: &str, tmp: &tempfile::TempDir, offline: Offline, secret: &str) {
    let root = tmp.path().to_owned();
    let before = state(&root);
    let Err(err) = capture(&racing(offline, |_| {})) else {
        panic!("{case}: captured")
    };
    let text = format!("{err:?}");
    assert!(text.contains("login-not-capturable"), "{case}: {text}");
    assert!(!text.contains(secret), "{case}: {text}");
    assert_eq!(
        state(&root),
        before,
        "{case}: the capture changed something"
    );
}

/// Review th-29ge74: `config.toml` is scanned as the exact bytes the save
/// writes, the whole file, and through TOML's escapes; never as a
/// re-encoding. Each removed value below is in the file only as TOML
/// spells it, and refuses the capture with nothing changed: one that spans
/// two identity entries (`a", "b`, the reviewer's case), one that spans two
/// adjacent header entries, one that spans a key and its value (`= "`),
/// and one written in the file only with a TOML escape (`/`).
#[test]
fn a_removed_value_as_config_toml_spells_it_refuses_the_capture() {
    let (tmp, offline) = project_with(
        "tp-ident-7f3a1%22%2C%20%22tp-mail-9c2e%40ident.test",
        |_| {},
    );
    declare(&offline, |d| {
        d.identity = vec!["tp-ident-7f3a1".into(), "tp-mail-9c2e@ident.test".into()];
    });
    refused_unchanged("identity list", &tmp, offline, "tp-mail");

    let (tmp, offline) = project_with("X-Tp-One%22%2C%20%22X-Tp-Two", |s| {
        for name in ["X-Tp-One", "X-Tp-Two"] {
            s.set_header(ExtraHeader::new(name, Secret::new("hv-1")).expect("header"))
                .expect("set");
        }
    });
    refused_unchanged("adjacent headers", &tmp, offline, "X-Tp-");

    // `login = "login-kept"`, the capture's own declaration.
    let (tmp, offline) = project_with("n%20%3D%20%22login-kept", |_| {});
    refused_unchanged("key and value", &tmp, offline, "n = ");

    let (tmp, offline) = project(|_| {});
    let path = tmp.path().join(".teapot/config.toml");
    let old = std::fs::read_to_string(&path).unwrap_or_default();
    std::fs::write(
        &path,
        format!(
            "{old}\n[[scope]]\nhost = \"app.example.test\"\npath = \"\\u002Fredeem\\u002Fabc123x\"\n"
        ),
    )
    .expect("hand edit");
    refused_unchanged("TOML escape", &tmp, offline, "abc123x");
}

/// Review th-2qegkn: through the command, a field name that decodes to a
/// NUL (two rounds here) refuses the capture, and nothing is written.
#[test]
fn a_field_name_with_a_control_character_writes_nothing() {
    let (tmp, offline) = project_with("%2Fredeem%2Fabc123x&next%2500ignored=v-tp-9a1c", |_| {});
    refused_unchanged("NUL name", &tmp, offline, "v-tp-9a1c");
}
