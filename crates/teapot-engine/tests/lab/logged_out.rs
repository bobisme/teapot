//! Lab tests of bn-2pcb (M4, notes/m4-layout.md): logged-out detection
//! against the testbed's own app, served on the virtual network.
//!
//! - Each logged-out shape (HTML `302` to the login, API `401` JSON, the
//!   `200` sign-in page of `/app/messages`) gives a proposed rule that
//!   matches the `anon` answer and not the logged-in one: the check run
//!   again with the rule says `logged-in` and that the rule matches `anon`.
//! - A session expired server-side (`POST /app/_expire`): the next send
//!   says `logged_out` with the rule, the event is counted on the engine
//!   clock, the session's state is not changed, and a check with no URL
//!   probes the last good page and says `logged-out`.
//! - A challenge page is never logged-out, while the same rule does flag a
//!   `403` that is no challenge (not vacuous), and a check whose probe is
//!   challenged says `unknown` (`blocked`).
//! - A check spends 2 units; a refused one (off scope) spends none; the
//!   dry run spends none; the refusals before sending.
//!
//! The sends go through `SessionSend` over the replay client as the engine
//! builds it (the gate from a real pass file with a ceiling, so units are
//! counted; the stop path; the window; the allocator; the challenge
//! classifier over the bundled signatures), on the lab runtime and clock.
//! The testbed's state is per process: these tests take turns with
//! `testbed_spa.rs` (`crate::testbed_spa::turn`, which resets it).

use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use hallpass::StateDir;
use teapot_api::commands::sessions_check::SessionCheck;
use teapot_api::registry::Exit;
use teapot_core::flow::{
    Destination, Headers, HttpVersion, Request, RequestLine, Scheme, Timing, WireBytes,
};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_core::session::{LoggedOutRule, Session, SessionName, SessionRef};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::challenge::Challenges;
use teapot_engine::clock::SharedClock;
use teapot_engine::dispatch::ConnSettings;
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::obs::counters::Counters;
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::replay::{Message, ReplayClient, ReplayParts, ReplaySettings, Send as Replay};
use teapot_engine::sessions::logged_out::{self, Probe};
use teapot_engine::sessions::{SessionRequest, SessionSend, SessionSent, Sessions};
use teapot_engine::stop::StopController;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_store::config::challenge::ChallengeConfig;
use time::OffsetDateTime;

const APP: &str = "app.example.test";
const APP_IP: &str = "192.0.2.10";
/// Resolvable, not in scope.
const OFF: &str = "off.example.net";
const OFF_IP: &str = "198.51.100.20";

const UNTIL: &str = "2030-01-01T01:00:00Z";
const CEILING: u64 = 100;
const MAX_STEPS: u64 = 6_000_000;

const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(10),
    body_idle: Duration::from_secs(10),
};

/// The redirect rule `sessions check` proposes for the HTML area.
const REDIRECT_RULE: &str = "status:3xx and res.header:location=\"/app/login\"";

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn name(text: &str) -> SessionName {
    SessionName::new(text).expect("name")
}

fn url(path: &str) -> String {
    format!("http://{APP}{path}")
}

// ---- the world ----------------------------------------------------------------------

fn pass_text() -> String {
    let mut text = format!(
        r#"format = 1
id = "logged-out-lab"
name = "logged-out lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "{UNTIL}"
revoked = false
"#
    );
    for (i, ip) in [APP_IP, OFF_IP].iter().enumerate() {
        let _ = write!(
            text,
            "\n[[destination]]\nlabel = \"d{i}\"\naddress = \"{ip}\"\nprotocol = \"tcp\"\nports = 80\n"
        );
    }
    let _ = write!(text, "\n[ceilings]\n{COUNTER} = {CEILING}\n");
    text
}

fn gate(dir: &Path, clock: &SharedClock) -> Gate {
    let path = dir.join("engagement.pass.toml");
    std::fs::write(&path, pass_text()).expect("write pass");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let gate = load::open(
        Some(&PassLocation {
            path,
            source: PassSource::Flag,
        }),
        GateSettings {
            relay: RelayPolicy::Block,
            required: false,
        },
        clock.clone(),
    );
    let mut scope = Scope::default();
    assert_eq!(scope.add(ScopeEntry::parse(APP).expect("entry")), Ok(true));
    gate.scope().replace(scope);
    gate
}

type Sender = SessionSend<ScriptedResolver, VirtualNet>;

struct Ran<T> {
    out: T,
    /// Units used (the ceiling less what the allocator can still send).
    units: u64,
}

/// Runs `scenario` with a `SessionSend` holding alice (no cookie, no rule)
/// against the testbed at the app's address.
fn run<T, F, Fut>(seed: u64, scenario: F) -> Ran<T>
where
    T: std::marker::Send + 'static,
    F: FnOnce(Cx, Sender) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = T> + std::marker::Send + 'static,
{
    let _turn = crate::testbed_spa::turn();
    let net = VirtualNet::new();
    let ip = |s: &str| [s.parse::<IpAddr>().expect("ip")];
    let resolver = ScriptedResolver::new()
        .script(APP, [Step::answer(ip(APP_IP))])
        .script(OFF, [Step::answer(ip(OFF_IP))]);
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = LabClock::default().shared();
    let gate = gate(dir.path(), &clock);
    let state = StateDir::new(dir.path().join("state").join("hallpass"));
    let sessions = Sessions::new(clock.clone());
    sessions.load(vec![Session::new(name("alice"), clock.now_utc())]);
    let lab =
        Lab::new("logged-out")
            .workers(2)
            .max_steps(MAX_STEPS)
            .run(seed, move |cx| async move {
                let peers = net.start(&cx).expect("peers");
                let listener = net.listen(sock(APP_IP, 80));
                let mut testbed = cx
                    .spawn(move |scx| async move {
                        name_task(&scx, "testbed");
                        teapot_testbed::server::serve(
                            scx,
                            listener,
                            None,
                            teapot_testbed::server::Recorder::new(),
                        )
                        .await;
                    })
                    .expect("spawn testbed");
                let stop = StopController::new(gate.clone(), clock.clone());
                let window = Window::new(gate.clone(), stop.clone(), clock.clone(), TIME);
                let allocator = Allocator::with(
                    &gate,
                    &stop,
                    &clock,
                    Arc::new(StateDirSpender(state)),
                    SpendOn::Caller,
                );
                let connector = RelayParts::new(Arc::new(gate.clone()), Vec::new()).connector(
                    &clock,
                    &Arc::new(resolver),
                    &Arc::new(net.clone()),
                    &ConnSettings {
                        upstream_timeout: TIME.connect,
                        ..ConnSettings::new(Duration::from_secs(5), Duration::from_secs(60))
                    },
                );
                let units = allocator.clone();
                let client = ReplayClient::new(ReplayParts {
                    connector: Arc::new(connector),
                    gate: gate.clone(),
                    window,
                    allocator,
                    capture: None,
                    bus: EventBus::new(BusConfig::default(), Counters::shared()),
                    clock,
                    settings: ReplaySettings::new(TIME),
                })
                .with_challenges(Challenges::bundled(ChallengeConfig::default()));
                let out = scenario(cx.clone(), SessionSend::new(client, sessions)).await;
                testbed.abort();
                let _ = testbed.join(&cx).await;
                peers.stop(&cx).await;
                (out, CEILING - units.left().expect("metered"))
            });
    let (out, units) = lab.output;
    drop(dir);
    Ran { out, units }
}

// ---- requests -------------------------------------------------------------------------

/// A fixed request time (no wall clock, no epoch).
fn at() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_893_456_000).expect("time")
}

fn request(method: &str, target: &str, form: bool) -> Request {
    let mut headers = Headers::default();
    headers.push("Host", APP);
    headers.push("Accept", "*/*");
    if form {
        headers.push("Content-Type", "application/x-www-form-urlencoded");
    }
    let raw = format!("{method} {target} HTTP/1.1\r\nHost: {APP}\r\n\r\n");
    Request {
        line: Some(RequestLine {
            method: WireBytes::from(method),
            target: WireBytes::from(target),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes(raw.into_bytes()),
        anomalies: Vec::new(),
        timing: Timing::starting(at()),
    }
}

fn send(method: &str, target: &str, body: Option<Vec<u8>>) -> Replay {
    let mut send = Replay::replay(
        Message::Request {
            request: Box::new(request(method, target, body.is_some())),
            body,
        },
        Destination {
            scheme: Scheme::Http,
            host: APP.to_owned(),
            port: 80,
        },
        None,
    );
    send.keep_answer = true;
    send
}

fn who(session: &str) -> Option<SessionRef> {
    Some(SessionRef::parse(session).expect("session"))
}

async fn as_(cx: &Cx, sender: &Sender, session: &str, replay: Replay) -> SessionSent {
    Box::pin(sender.send(cx, SessionRequest::new(replay, who(session))))
        .await
        .expect("sent")
}

fn status(sent: &SessionSent) -> Option<u16> {
    sent.replayed.hops.first().and_then(|h| h.status)
}

/// Logs alice in (as the testbed's login form wants): the token from the
/// form fetched as anon, then the form posted as alice, whose jar learns
/// `sid`.
async fn log_in(cx: &Cx, sender: &Sender) {
    let form = as_(cx, sender, "anon", send("GET", "/app/login", None)).await;
    let body = form.replayed.hops[0]
        .answer
        .as_ref()
        .and_then(|a| a.response_body.clone())
        .expect("the form");
    let page = String::from_utf8_lossy(&body);
    let marker = "name=\"csrf_token\" value=\"";
    let start = page.find(marker).expect("a token") + marker.len();
    let token = &page[start..start + page[start..].find('"').expect("quote")];
    let fields =
        format!("username=alice&password=alice-pass-1&csrf_token={token}&next=%2Fapp%2Faccount");
    let posted = as_(
        cx,
        sender,
        "alice",
        send("POST", "/app/login", Some(fields.into_bytes())),
    )
    .await;
    assert_eq!(status(&posted), Some(302), "logged in");
}

fn set_rule(sender: &Sender, rule: Option<&str>) {
    sender
        .sessions()
        .update(&name("alice"), |s| {
            s.logged_out = rule.map(|r| LoggedOutRule::new(r).expect("rule"));
        })
        .expect("alice");
}

async fn check(cx: &Cx, sender: &Sender, probe: Probe) -> SessionCheck {
    logged_out::check(cx, sender, &probe)
        .await
        .expect("checked")
}

fn probe(path: Option<&str>) -> Probe {
    Probe::new("alice", path.map(url))
}

// ---- the tests -------------------------------------------------------------------------

#[test]
fn each_logged_out_shape_gives_a_rule_that_matches_anon_and_not_the_logged_in_answer() {
    let shapes = [
        ("/app/account", "redirect"),
        ("/app/api/me", "status"),
        ("/app/messages", "marker"),
    ];
    let ran = run(1, move |cx, sender| async move {
        log_in(&cx, &sender).await;
        let mut seen = Vec::new();
        for (path, _) in shapes {
            set_rule(&sender, None);
            let proposed = check(&cx, &sender, probe(Some(path))).await;
            let rule = proposed.proposed.clone().expect("a proposal");
            set_rule(&sender, Some(&rule));
            let again = check(&cx, &sender, probe(Some(path))).await;
            seen.push((proposed, again));
        }
        seen
    });
    for ((path, basis), (proposed, again)) in shapes.iter().zip(&ran.out) {
        // No rule: unknown, and a rule proposed, keyed as preferred.
        assert_eq!(
            proposed.state.as_deref(),
            Some("unknown"),
            "{path}: {proposed:?}"
        );
        assert_eq!(proposed.reason.as_deref(), Some("no-rule"), "{path}");
        assert_eq!(
            proposed.proposed_basis.as_deref(),
            Some(*basis),
            "{path}: {proposed:?}"
        );
        assert!(!proposed.saved);
        assert_eq!(proposed.units, 2);
        // With the proposed rule: the logged-in answer is not matched and
        // the anon answer is.
        assert_eq!(
            again.state.as_deref(),
            Some("logged-in"),
            "{path}: {again:?}"
        );
        assert_eq!(again.rule_matches_anon, Some(true), "{path}: {again:?}");
        assert_eq!(again.rule, proposed.proposed, "{path}");
        assert_eq!(again.logged_out_events, 0, "{path}");
    }
    let rules: Vec<&str> = ran
        .out
        .iter()
        .map(|(p, _)| p.proposed.as_deref().unwrap_or_default())
        .collect();
    assert_eq!(rules[0], REDIRECT_RULE);
    assert_eq!(rules[1], "status:401");
    assert!(rules[2].starts_with("res.body:"), "{}", rules[2]);
    assert!(
        rules[2].to_ascii_lowercase().contains("sign in"),
        "{}",
        rules[2]
    );
    // Login (2) and six checks of 2.
    assert_eq!(ran.units, 2 + 6 * 2);
}

#[test]
fn a_session_expired_server_side_is_logged_out_on_its_next_send_and_the_event_is_counted() {
    let ran = run(2, |cx, sender| async move {
        log_in(&cx, &sender).await;
        set_rule(&sender, Some(&format!("status:401 or ({REDIRECT_RULE})")));
        let state_before = sender.sessions().with(&name("alice"), |s| s.state.clone());
        let fine = as_(&cx, &sender, "alice", send("GET", "/app/account", None)).await;
        let before = logged_out::events(sender.sessions(), &name("alice"));
        let expired = as_(
            &cx,
            &sender,
            "alice",
            send("POST", "/app/_expire", Some(Vec::new())),
        )
        .await;
        let page = as_(&cx, &sender, "alice", send("GET", "/app/account", None)).await;
        let api = as_(&cx, &sender, "alice", send("GET", "/app/api/me", None)).await;
        let after = logged_out::events(sender.sessions(), &name("alice"));
        let state_after = sender.sessions().with(&name("alice"), |s| s.state.clone());
        // No URL: the last page alice fetched well.
        let checked = check(&cx, &sender, probe(None)).await;
        (
            fine,
            before,
            expired,
            page,
            api,
            after,
            (state_before, state_after),
            checked,
        )
    });
    let (fine, before, expired, page, api, after, (state_before, state_after), checked) = ran.out;
    assert_eq!(status(&fine), Some(200));
    assert!(fine.logged_out.is_none() && !fine.is_logged_out());
    assert_eq!(before.count, 0);
    assert_eq!(status(&expired), Some(200));
    // The HTML area: a 302 to the login.
    assert_eq!(status(&page), Some(302));
    let marked = page.logged_out.expect("logged out");
    assert!(marked.logged_out);
    assert_eq!(marked.rule, format!("status:401 or ({REDIRECT_RULE})"));
    assert_eq!((marked.hop, marked.status), (0, Some(302)));
    let shown = serde_json::to_value(&marked).expect("json");
    assert_eq!(shown["logged_out"], serde_json::Value::Bool(true));
    // The API area: a 401.
    assert_eq!(status(&api), Some(401));
    assert!(api.is_logged_out());
    // Counted, on the engine clock; the session's state is not changed.
    assert_eq!(after.count, 2);
    assert!(after.last_at.is_some());
    assert_eq!(state_before, state_after);
    // The check probed the last good page (the account) and says so.
    assert_eq!(checked.url_from, "last-used");
    assert_eq!(checked.url, url("/app/account"));
    assert_eq!(checked.state.as_deref(), Some("logged-out"), "{checked:?}");
    assert_eq!(checked.matched, checked.rule);
    assert_eq!(
        checked.logged_out_events, 3,
        "the probe's own answer counted"
    );
    assert!(checked.last_logged_out.is_some());
}

#[test]
fn a_challenge_page_is_never_logged_out_while_the_same_rule_flags_a_plain_403() {
    let ran = run(3, |cx, sender| async move {
        log_in(&cx, &sender).await;
        set_rule(&sender, Some("status:401 or status:403"));
        // alice is no admin: a 403 that is no challenge.
        let admin = as_(&cx, &sender, "alice", send("GET", "/app/admin", None)).await;
        let challenged = as_(&cx, &sender, "alice", send("GET", "/app/challenge", None)).await;
        let events = logged_out::events(sender.sessions(), &name("alice"));
        let checked = check(&cx, &sender, probe(Some("/app/challenge"))).await;
        (admin, challenged, events, checked)
    });
    let (admin, challenged, events, checked) = ran.out;
    // The control: the rule does flag a 403.
    assert_eq!(status(&admin), Some(403));
    assert!(admin.blocked().is_none());
    assert!(admin.is_logged_out(), "{:?}", admin.logged_out);
    // The challenge page: a 403 too, blocked, never logged-out.
    assert_eq!(status(&challenged), Some(403));
    assert!(
        challenged.blocked().is_some(),
        "the classifier saw a challenge"
    );
    assert!(challenged.logged_out.is_none());
    assert_eq!(events.count, 1, "only the admin answer");
    // A check whose probe is challenged: unknown, blocked.
    assert_eq!(checked.state.as_deref(), Some("unknown"), "{checked:?}");
    assert_eq!(checked.reason.as_deref(), Some("blocked"));
    assert!(checked.blocked.is_some());
    assert!(checked.matched.is_none());
}

#[test]
fn a_check_spends_two_units_and_a_refused_or_dry_run_check_spends_none() {
    let ran = run(4, |cx, sender| async move {
        let off = logged_out::check(
            &cx,
            &sender,
            &Probe::new("alice", Some(format!("http://{OFF}/x"))),
        )
        .await
        .expect_err("off scope");
        let no_url = logged_out::check(&cx, &sender, &probe(None))
            .await
            .expect_err("no url");
        let anon = logged_out::check(&cx, &sender, &Probe::new("anon", Some(url("/app/account"))))
            .await
            .expect_err("anon");
        let unknown = logged_out::check(
            &cx,
            &sender,
            &Probe::new("carol", Some(url("/app/account"))),
        )
        .await
        .expect_err("carol");
        let plan = logged_out::plan(&sender, &probe(Some("/app/account"))).expect("plan");
        let went = check(&cx, &sender, probe(Some("/app/account"))).await;
        (off, no_url, anon, unknown, plan, went)
    });
    let (off, no_url, anon, unknown, plan, went) = ran.out;
    assert_eq!(off.exit(), Exit::Refused, "{off:?}");
    assert_eq!(no_url.exit(), Exit::Usage);
    assert_eq!(no_url.reason(), "probe-url-needed");
    // bn-slr6: the message says to pass --url; the fix runs as printed and
    // lists the pages to choose from (it was a made-up URL).
    assert!(no_url.message().contains("--url"), "{no_url:?}");
    assert_eq!(no_url.fix(), Some("teapot sitemap show"), "{no_url:?}");
    assert_eq!(anon.reason(), "bad-session-name");
    assert_eq!(unknown.reason(), "no-such-session");
    assert!(plan.dry_run);
    assert_eq!(plan.units, 2);
    assert!(plan.state.is_none());
    // Logged out from the start: no rule, so unknown, and a rule proposed.
    assert_eq!(went.units, 2);
    assert_eq!(went.state.as_deref(), Some("unknown"));
    // Only the check that went spent: 2 units.
    assert_eq!(ran.units, 2);
}
