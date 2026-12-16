//! Simulator tests of bn-oy72: the session offer.
//!
//! The command client is the real offline registry (scope is real: one
//! entry is added first) except for the `flows list in:scope` read the offer
//! makes, which answers rows and the engine's `session-offer` advice as the
//! test sets them, and its lookup of flow IDs in scope, which answers those
//! the test has not taken out of scope.

use std::borrow::Cow;
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::registry::{
    Advice, AdviceLevel, Client, ClientKind, CollectItems, CommandError, Envelope, Exit, ItemSink,
    Request,
};
use teapot_engine::commands::{Offline, offline_registry};
use teapot_engine::sessions::offer;
use teapot_tui::app::App;
use teapot_tui::app::client::{Call, CommandClient, RegistryClient, SharedClient};
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Simulator};
use teapot_tui::shell::session_offer::dismissal_key;
use time::macros::datetime;

use super::support::{LARGE, SMALL};

fn block_on<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("a handler waited"),
    }
}

/// What the stand-in engine answers the offer's read: the lowest row ID
/// and the advice.
#[derive(Default)]
struct Answer {
    rows: Vec<u64>,
    advice: Vec<Advice>,
    reads: u32,
    /// Flows whose host is out of scope now.
    out_of_scope: Vec<u64>,
    /// Flow IDs looked up in scope.
    looked_up: Vec<u64>,
}

struct Rigged<C> {
    inner: RegistryClient<C>,
    answer: Arc<Mutex<Answer>>,
}

impl<C: Send + 'static> CommandClient for Rigged<C>
where
    RegistryClient<C>: CommandClient,
{
    fn invoke(
        &mut self,
        call: &Call,
        items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        if call.command == "flows.list"
            && call.args["filter"] == json!(["in:scope"])
            && let Some(ids) = call.args["ids"].as_array()
        {
            let ids: Vec<u64> = ids.iter().filter_map(Value::as_u64).collect();
            self.answer.lock().expect("lock").looked_up.extend(&ids);
            let out = self.answer.lock().expect("lock").out_of_scope.clone();
            let rows: Vec<Value> = ids
                .iter()
                .filter(|id| !out.contains(id))
                .map(|id| json!({"id": id}))
                .collect();
            return Ok(Envelope {
                key: Cow::Borrowed("flows"),
                value: Value::Array(rows),
                advice: Vec::new(),
                exit: Exit::Success,
            });
        }
        if call.command == "flows.list" && call.args["filter"] == json!(["in:scope"]) {
            let mut answer = self.answer.lock().expect("lock");
            answer.reads += 1;
            let rows: Vec<Value> = answer.rows.iter().map(|id| json!({"id": id})).collect();
            return Ok(Envelope {
                key: Cow::Borrowed("flows"),
                value: Value::Array(rows),
                advice: answer.advice.clone(),
                exit: Exit::Success,
            });
        }
        if call.command == "flows.list" && call.args["count"] == json!(true) {
            return Ok(Envelope {
                key: "count".into(),
                value: json!({"matched": 0, "at_most": 0, "complete": true}),
                advice: Vec::new(),
                exit: Exit::Success,
            });
        }
        self.inner.invoke(call, items)
    }
}

/// The engine's advice for a login at `POST /login/correcthorsebattery`
/// (a path that holds a password): its subject is the engine's own, which
/// names no path.
fn login_offer() -> Advice {
    let subject = offer::login_subject("POST", "https://app.example.com", None);
    Advice::new(
        AdviceLevel::Info,
        "session-offer",
        format!(
            "{subject}: flow 12 logged in and no session holds it yet; save it as a session (cookies, and a login macro that logs in again)"
        ),
    )
    .with_command("teapot sessions capture alice --from 12")
}

fn token_offer() -> Advice {
    Advice::new(
        AdviceLevel::Info,
        "session-offer",
        "bearer token 1a2b3c4d on https://app.example.com: flow 15 sends it in Authorization and no session holds it yet; save it as a header session",
    )
    .with_command("teapot sessions capture bearer-1a2b3c4d --from 15")
}

/// Runs a registry command on the project.
type Registry = Box<dyn Fn(&str, Value)>;

struct Rig {
    sim: Simulator<App>,
    answer: Arc<Mutex<Answer>>,
    file: std::path::PathBuf,
    registry: Registry,
    _tmp: tempfile::TempDir,
}

fn rig() -> Rig {
    rig_with(None)
}

/// [`rig`], with the dismissal file holding `old` first.
fn rig_with(old: Option<&str>) -> Rig {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("acme");
    let at = datetime!(2026-12-01 12:00 UTC);
    let registry = || offline_registry(Some(dir.clone())).expect("registry");
    let context = || Offline::new(Some(dir.clone()));
    let run = {
        let dir = dir.clone();
        move |command: &str, args: Value| {
            let request = Request::new(command, args, Client::new(ClientKind::Cli), at);
            block_on(
                offline_registry(Some(dir.clone()))
                    .expect("registry")
                    .invoke(
                        &Offline::new(Some(dir.clone())),
                        &request,
                        &mut CollectItems::default(),
                    ),
            )
            .unwrap_or_else(|e| panic!("{command}: {e:?}"));
        }
    };
    run("projects.init", json!({}));
    run("scope.add", json!({"target": "app.example.com"}));
    let answer = Arc::new(Mutex::new(Answer::default()));
    let client = Rigged {
        inner: RegistryClient::new(registry(), context(), Box::new(move || at)),
        answer: Arc::clone(&answer),
    };
    let file = dir.join("tui-session-offer.json");
    if let Some(old) = old {
        std::fs::write(&file, old).expect("old file");
    }
    let app = App::new(LogBuffer::default())
        .with_client(SharedClient::new(client))
        .with_session_offer_file(file.clone());
    app.session_offer().set_poll_every(Duration::ZERO);
    Rig {
        sim: Simulator::new(app),
        answer,
        file,
        registry: Box::new(run),
        _tmp: tmp,
    }
}

impl Rig {
    fn set(&self, rows: &[u64], advice: Vec<Advice>) {
        let mut a = self.answer.lock().expect("lock");
        a.rows = rows.to_vec();
        a.advice = advice;
    }

    /// Two ticks: scope is read, then the offers.
    fn read(&mut self) {
        self.sim.event(&Event::Tick);
        self.sim.event(&Event::Tick);
    }

    fn screen(&mut self) -> String {
        self.sim.screen(SMALL.0, SMALL.1).text()
    }
}

/// At 80 columns the words are fewer so the keys show; no path.
const LOGIN_LINE: &str =
    "Session: login at POST https://app.example.com seen. c saves  X dismisses";

#[test]
fn a_login_no_session_holds_is_offered_and_c_opens_its_capture_command() {
    let mut rig = rig();
    rig.set(&[10, 11, 12], vec![login_offer()]);
    assert!(!rig.screen().contains("Session:"), "no read yet");
    rig.read();
    assert!(
        rig.answer.lock().expect("lock").reads >= 1,
        "the offer was read"
    );
    let screen = rig.screen();
    assert!(screen.contains(LOGIN_LINE), "{screen}");

    // One key: the `:` line with the command, to run with Enter.
    rig.sim.key(Key::char('c'));
    assert_eq!(rig.sim.model().overlays().top(), Some("command"));
    let screen = rig.screen();
    assert!(
        screen.contains("sessions capture alice --from 12"),
        "{screen}"
    );
    rig.sim.key(Key::new(KeyCode::Esc));
    assert_eq!(rig.sim.model().overlays().top(), None);
}

#[test]
fn a_dismissed_offer_stays_dismissed_and_the_next_one_shows() {
    let mut rig = rig();
    rig.set(&[10, 12, 15], vec![login_offer(), token_offer()]);
    rig.read();
    assert!(rig.screen().contains(LOGIN_LINE));
    rig.sim.key(Key::char('X'));
    let screen = rig.screen();
    assert!(!screen.contains("login at POST"), "{screen}");
    // The token is shown by its fingerprint, never its value; at 160
    // columns the whole subject shows.
    assert!(
        screen.contains(
            "Session: bearer token 1a2b3c4d on https://app.examp… seen. c saves  X dismisses"
        ),
        "{screen}"
    );
    let wide = rig.sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        wide.contains(
            "Session: bearer token 1a2b3c4d on https://app.example.com seen, no session holds it. c saves it   X dismisses"
        ),
        "{wide}"
    );
    rig.sim.key(Key::char('X'));
    assert!(!rig.screen().contains("Session:"));

    // Read again: both still offered by the engine, both stay dismissed,
    // and the file keeps them for the next TUI on this project.
    rig.read();
    assert!(!rig.screen().contains("Session:"));
    // bn-oy72: a fingerprint of the subject, never the subject.
    let kept = std::fs::read_to_string(&rig.file).expect("the file");
    let key = dismissal_key("login at POST https://app.example.com");
    assert!(kept.contains(&format!("\"{key}\"")), "{kept}");
    for text in ["login", "app.example.com", "1a2b3c4d", "flow 12"] {
        assert!(!kept.contains(text), "{text} kept: {kept}");
    }

    // With nothing offered, `c` says so and opens nothing.
    rig.sim.key(Key::char('c'));
    assert_eq!(rig.sim.model().overlays().top(), None);
}

#[test]
fn an_offer_stays_while_its_flow_is_older_than_the_rows_read_and_goes_once_held() {
    let mut rig = rig();
    rig.set(&[10, 12], vec![login_offer()]);
    rig.read();
    assert!(rig.screen().contains(LOGIN_LINE));

    // Newer traffic pushed flow 12 out of the rows read: the offer stays.
    rig.set(&[40, 41, 42], Vec::new());
    rig.read();
    assert!(rig.screen().contains(LOGIN_LINE), "{}", rig.screen());

    // Flow 12 is among the rows again, and no longer offered (a session
    // holds it now): the offer goes.
    rig.set(&[11, 12, 13], Vec::new());
    rig.read();
    assert!(!rig.screen().contains("Session:"), "{}", rig.screen());
}

/// bn-oy72 review: a symlink or a hard link planted at the old temporary
/// name (`tui-session-offer.json.tmp`) to another file: the dismissal is
/// kept, and the other file is unchanged.
#[test]
fn a_dismissal_never_writes_through_a_planted_link() {
    for hard in [false, true] {
        let mut rig = rig();
        let dir = rig.file.parent().expect("dir").to_owned();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "precious").expect("victim");
        let planted = dir.join("tui-session-offer.json.tmp");
        if hard {
            std::fs::hard_link(&victim, &planted).expect("hard link");
        } else {
            std::os::unix::fs::symlink(&victim, &planted).expect("symlink");
        }
        rig.set(&[12], vec![login_offer()]);
        rig.read();
        assert!(rig.screen().contains(LOGIN_LINE));
        rig.sim.key(Key::char('X'));
        assert!(!rig.screen().contains("Session:"));
        assert_eq!(
            std::fs::read_to_string(&victim).expect("victim"),
            "precious",
            "hard link: {hard}"
        );
        let kept = std::fs::read_to_string(&rig.file).expect("the file");
        let key = dismissal_key("login at POST https://app.example.com");
        assert!(kept.contains(&key), "{kept}");
    }
}

/// bn-oy72 re-review C: the operator removes the offered host from scope.
/// With no scope left, the offer goes at once; with another host still in
/// scope, the kept offer is looked up by its flow ID and goes. Either way
/// the row and `c` no longer give the capture command. And `c` itself
/// looks the flow up before it opens the command.
#[test]
fn an_offer_whose_host_left_scope_is_neither_shown_nor_opened() {
    // No scope left.
    let mut rig = self::rig();
    rig.set(&[12], vec![login_offer()]);
    rig.read();
    assert!(rig.screen().contains(LOGIN_LINE));
    (rig.registry)("scope.remove", json!({"target": "app.example.com"}));
    rig.answer.lock().expect("lock").out_of_scope = vec![12];
    rig.set(&[], Vec::new());
    rig.read();
    let screen = rig.screen();
    assert!(!screen.contains("Session:"), "{screen}");
    rig.sim.key(Key::char('c'));
    assert_eq!(rig.sim.model().overlays().top(), None);
    assert!(
        !rig.screen().contains("sessions capture"),
        "{}",
        rig.screen()
    );

    // Another host still in scope: the offer was kept from an earlier read
    // (flow 12 is older than the rows read), and its lookup says it is out
    // of scope now.
    let mut rig = self::rig();
    rig.set(&[12], vec![login_offer()]);
    rig.read();
    assert!(rig.screen().contains(LOGIN_LINE));
    (rig.registry)("scope.add", json!({"target": "other.example.com"}));
    (rig.registry)("scope.remove", json!({"target": "app.example.com"}));
    rig.answer.lock().expect("lock").out_of_scope = vec![12];
    rig.set(&[40, 41], Vec::new());
    rig.read();
    assert!(
        rig.answer.lock().expect("lock").looked_up.contains(&12),
        "the kept offer was looked up"
    );
    let screen = rig.screen();
    assert!(!screen.contains("Session:"), "{screen}");
    rig.sim.key(Key::char('c'));
    assert_eq!(rig.sim.model().overlays().top(), None);
    assert!(
        !rig.screen().contains("sessions capture"),
        "{}",
        rig.screen()
    );

    // Scope narrowed between the last read and `c`: the offer still shows,
    // and `c` looks its flow up first and opens nothing.
    let mut rig = self::rig();
    rig.set(&[12], vec![login_offer()]);
    rig.read();
    assert!(rig.screen().contains(LOGIN_LINE));
    rig.answer.lock().expect("lock").out_of_scope = vec![12];
    rig.sim.key(Key::char('c'));
    assert_eq!(rig.sim.model().overlays().top(), None);
    let screen = rig.screen();
    assert!(!screen.contains("sessions capture"), "{screen}");
    assert!(!screen.contains("Session:"), "{screen}");
}

/// bn-oy72: a dismissal file an older TUI wrote with subjects as text is
/// read as their keys (the offer stays dismissed), and the next write keeps
/// no subject.
#[test]
fn an_older_dismissal_file_is_read_as_keys_and_rewritten_without_subjects() {
    let mut rig = rig_with(Some(
        r#"{"dismissed":["login at POST https://app.example.com"]}"#,
    ));
    rig.set(&[12, 15], vec![login_offer(), token_offer()]);
    rig.read();
    let screen = rig.screen();
    assert!(!screen.contains("login at POST"), "{screen}");
    assert!(screen.contains("bearer token 1a2b3c4d"), "{screen}");
    rig.sim.key(Key::char('X'));
    let kept = std::fs::read_to_string(&rig.file).expect("the file");
    for text in ["login", "bearer", "app.example.com", "1a2b3c4d"] {
        assert!(!kept.contains(text), "{text} kept: {kept}");
    }
}

/// bn-y6tby: a subject of wide, emoji, combining or control text is measured
/// in columns, so the keys after it always show whole, and no control byte
/// is drawn.
#[test]
fn a_subject_of_hard_text_is_cut_by_columns_and_keeps_the_keys() {
    for text in super::support::HARD_TEXT {
        for (w, h) in [SMALL, LARGE] {
            let mut rig = rig();
            let subject = format!("login at POST https://{text}.example.com");
            let advice = Advice::new(
                AdviceLevel::Info,
                "session-offer",
                format!("{subject}: flow 12 logged in and no session holds it yet; save it"),
            )
            .with_command("teapot sessions capture alice --from 12");
            rig.set(&[10, 11, 12], vec![advice]);
            rig.read();
            let screen = rig.sim.screen(w, h);
            super::support::assert_no_control(&screen, "the session offer");
            if text.contains('\u{1b}') && w == LARGE.0 {
                // The bytes are named, not dropped unseen.
                assert!(screen.contains("\\x1b"), "{}", screen.text());
            }
            let y = (0..screen.height())
                .find(|&y| screen.row(y).contains("Session:"))
                .unwrap_or_else(|| panic!("no offer row for {text:?}:\n{}", screen.text()));
            // The keys show whole at the end of the row, and the row is
            // not wider than the screen: a cut that counted characters
            // would push them off.
            let row = screen.row(y);
            assert!(row.contains("X dismisses"), "{w}: {row}");
            assert!(
                screen.find_in_row(y, "c saves").is_some(),
                "{w} {text:?}: {row}"
            );
        }
    }
}
