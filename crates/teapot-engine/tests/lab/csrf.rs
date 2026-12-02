//! Lab tests of bn-1143 (M4, notes/m4-layout.md): a replayed form POST with
//! a session gets the fresh token (and fails 403 without the stage); the
//! substitution is in the flow's edit record; one source fetch when no
//! value was seen.
//!
//! The origin is the testbed's own `/app/` application (bn-3gfk: a
//! single-use token per session, rotated on every authenticated render,
//! delivered as a hidden field, `<meta name="csrf-token">` and the
//! `X-CSRF-Token` header; a stale token is `403`), served on the virtual
//! network at two addresses: the app's host, which is alice's origin, and
//! another in-scope host, which is not. The sends go through `SessionSend`
//! over the replay client as the engine builds it (a real pass file, the
//! stop path, the window, a metered allocator, the connector, a real store
//! with the session row written through `WriterPersist`). What the testbed
//! did is read from its counters; what was recorded, from the store.
//!
//! The testbed's state is one per process: these tests take the same turn
//! as `testbed_spa.rs` (which resets it) and read counter differences.
//!
//! bn-2ife: `--session` on the command line is not merged yet; these tests
//! name the session through `SessionRequest` as `flows replay --session`
//! will (`// bn-2ife: --session` marks each place).

use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use asupersync::Cx;
use hallpass::StateDir;
use serde_json::json;
use teapot_core::flow::{
    Destination, Flow, FlowId, Headers, HttpVersion, Request, RequestLine, Scheme, Timing,
    WireBytes,
};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_core::session::{CsrfState, OriginPattern, Session, SessionName, SessionRef};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::clock::SharedClock;
use teapot_engine::dispatch::ConnSettings;
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::jobs::{JobSpec, Jobs, JobsParts, MemoryRecords, RequestTarget};
use teapot_engine::obs::counters::Counters;
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::loop_guard::OwnListeners;
use teapot_engine::replay::{Message, ReplayClient, ReplayParts, ReplaySettings, Send as Replay};
use teapot_engine::sessions::csrf::{NOT_REFRESHED, SOURCE_TAG, UNKNOWN_SOURCE};
use teapot_engine::sessions::{
    CsrfEdit, SendOptions, SessionRequest, SessionSend, SessionSent, Sessions, WriterPersist,
};
use teapot_engine::stop::StopController;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::jobs::JobLimits;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::FlowReader;
use teapot_store::writer::WriterConfig;
use teapot_testbed::endpoints::app::state;
use time::OffsetDateTime;

const PROXY: &str = "127.0.0.1:8080";
const APP: &str = "app.example.test";
const APP_IP: &str = "192.0.2.10";
/// In scope, served by the same testbed, but not one of alice's origins.
const OTHER: &str = "other.example.test";
const OTHER_IP: &str = "192.0.2.20";
const UNTIL: &str = "2030-01-01T01:00:00Z";
const CEILING: u64 = 500;
const MAX_STEPS: u64 = 20_000_000;
/// Parallel state-changing sends on one session.
const PARALLEL: usize = 4;
/// A fixed time for the session rows (no wall clock, no epoch).
const T0: i64 = 1_790_000_000;

const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(10),
    body_idle: Duration::from_secs(10),
};

/// The used-up token a recorded profile POST carries.
const STALE: &str = "csrf-0001";

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn scope() -> Scope {
    let mut s = Scope::default();
    for text in [APP, OTHER] {
        assert_eq!(s.add(ScopeEntry::parse(text).expect("entry")), Ok(true));
    }
    s
}

fn resolver() -> ScriptedResolver {
    let ip = |s: &str| [s.parse::<IpAddr>().expect("ip")];
    ScriptedResolver::new()
        .script(APP, [Step::answer(ip(APP_IP))])
        .script(OTHER, [Step::answer(ip(OTHER_IP))])
}

fn pass_text() -> String {
    let mut text = format!(
        r#"format = 1
id = "csrf-lab"
name = "csrf lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "{UNTIL}"
revoked = false
"#
    );
    for (i, ip) in [APP_IP, OTHER_IP].iter().enumerate() {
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
    gate.scope().replace(scope());
    gate
}

// ---- the store -------------------------------------------------------------------

struct Store {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
}

fn fixed_time() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(T0).expect("a time")
}

impl Store {
    fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("csrf-test").expect("acquire");
        let supervisor = CaptureSupervisor::start(
            SupervisorParts {
                dir: dir.clone(),
                writer: WriterConfig {
                    batch_window: Duration::from_millis(5),
                    ..WriterConfig::default()
                },
                blobs: BlobConfig::default(),
                budget: BudgetConfig {
                    max_store: 64 * 1024 * 1024,
                    min_free: 16 * 1024 * 1024,
                    check_interval: Duration::from_secs(600),
                    ..BudgetConfig::default()
                },
                probes: Arc::new(SystemProbes),
                clock: Arc::new(fixed_time),
                gate: GcGate::new(),
            },
            &acquired.lock,
        )
        .expect("supervisor");
        Self {
            _tmp: tmp,
            dir,
            _acquired: acquired,
            supervisor: Some(supervisor),
        }
    }

    fn handle(&self) -> CaptureHandle {
        self.supervisor.as_ref().expect("running").handle()
    }

    /// Stops the writer; every flow, and the session rows.
    fn finish(mut self) -> (Vec<Flow>, Vec<Session>) {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let conn = open_read(&self.dir).expect("reader");
        let ids: Vec<i64> = conn
            .prepare("SELECT id FROM flows ORDER BY id")
            .expect("prepare")
            .query_map((), |r| r.get(0))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        let reader = FlowReader::open(&self.dir).expect("flow reader");
        let flows = ids
            .into_iter()
            .map(|id| {
                let id = FlowId(u64::try_from(id).expect("id"));
                reader.get(id).expect("get").expect("flow")
            })
            .collect();
        let sessions = teapot_store::sessions::list(&conn)
            .expect("sessions")
            .iter()
            .filter_map(|s| teapot_store::sessions::load(&conn, &s.name).expect("session"))
            .collect();
        (flows, sessions)
    }
}

// ---- the world -------------------------------------------------------------------

fn alice_name() -> SessionName {
    SessionName::new("alice").expect("name")
}

/// alice: no cookies yet, the app as her only origin.
fn alice() -> Session {
    let mut s = Session::new(alice_name(), fixed_time());
    s.set_origins(vec![
        OriginPattern::parse("http://app.example.test").expect("origin"),
    ])
    .expect("origins");
    s
}

#[derive(Clone)]
struct Ctl {
    sender: SessionSend<ScriptedResolver, VirtualNet>,
    sessions: Sessions,
    jobs: Jobs,
}

struct Ran<T> {
    out: T,
    flows: Vec<Flow>,
    sessions: Vec<Session>,
    /// Units used by the run.
    units: u64,
}

/// Serves the testbed at `ip`:80 on the virtual network.
fn spawn_testbed(cx: &Cx, net: &VirtualNet, ip: &str) -> asupersync::runtime::TaskHandle<()> {
    let listener = net.listen(sock(ip, 80));
    cx.spawn(move |scx| async move {
        name_task(&scx, "testbed");
        teapot_testbed::server::serve(scx, listener, None, teapot_testbed::server::Recorder::new())
            .await;
    })
    .expect("spawn testbed")
}

fn run<T, F, Fut>(seed: u64, scenario: F) -> Ran<T>
where
    T: std::marker::Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = T> + std::marker::Send + 'static,
{
    let net = VirtualNet::new();
    let store = Store::start();
    let capture = store.handle();
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = LabClock::default().shared();
    let gate = gate(dir.path(), &clock);
    let state_dir = StateDir::new(dir.path().join("state").join("hallpass"));
    let config: PathBuf = dir.path().join("config.toml");
    // alice's row, as `sessions create` writes it.
    capture
        .run_on_writer(|conn, _, _, _| {
            teapot_store::sessions::create(conn, &alice()).expect("create");
            teapot_store::writer::WriterJobOutcome::no_flow_change(())
        })
        .expect("writer");
    let sessions = Sessions::new(clock.clone());
    sessions.load([alice()]);
    sessions.persist_with(Arc::new(WriterPersist::new(capture.clone(), config)));
    let lab = Lab::new("csrf")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let mut origins = vec![
                spawn_testbed(&cx, &net, APP_IP),
                spawn_testbed(&cx, &net, OTHER_IP),
            ];
            let stop = StopController::new(gate.clone(), clock.clone());
            let window = Window::new(gate.clone(), stop.clone(), clock.clone(), TIME);
            let allocator = Allocator::with(
                &gate,
                &stop,
                &clock,
                Arc::new(StateDirSpender(state_dir)),
                SpendOn::Caller,
            );
            let jobs = Jobs::new(JobsParts {
                stop: stop.clone(),
                window: window.clone(),
                allocator: allocator.clone(),
                clock: clock.clone(),
                gate: gate.clone(),
                scope: gate.scope().clone(),
                instance: "lab".to_owned(),
                limits: JobLimits::default(),
                records: MemoryRecords::new(),
                challenge_host_limit: 3,
                challenge_solve: true,
            });
            let connector = RelayParts {
                shared: Some(OwnListeners::new(vec![PROXY.parse().expect("addr")])),
                ..RelayParts::new(Arc::new(gate.clone()), Vec::new())
            }
            .connector(
                &clock,
                &Arc::new(resolver()),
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
                capture: Some(capture),
                bus: EventBus::new(BusConfig::default(), Counters::shared()),
                clock,
                settings: ReplaySettings::new(TIME),
            });
            let ctl = Ctl {
                sender: SessionSend::new(client, sessions.clone()),
                sessions: sessions.clone(),
                jobs,
            };
            let out = scenario(cx.clone(), ctl).await;
            // The engine's teardown: what was learned is written.
            sessions.stop();
            for task in &mut origins {
                task.abort();
            }
            for mut task in origins {
                let _ = task.join(&cx).await;
            }
            peers.stop(&cx).await;
            (out, CEILING - units.left().expect("metered"))
        });
    let (out, units) = lab.output;
    let (flows, sessions) = store.finish();
    drop(dir);
    Ran {
        out,
        flows,
        sessions,
        units,
    }
}

// ---- requests ----------------------------------------------------------------------

fn http(host: &str) -> Destination {
    Destination {
        scheme: Scheme::Http,
        host: host.to_owned(),
        port: 80,
    }
}

fn request(method: &str, target: &str, host: &str, extra: &[(&str, &str)]) -> Request {
    let mut headers = Headers::default();
    headers.push("Host", host);
    for (n, v) in extra {
        headers.push(*n, *v);
    }
    Request {
        line: Some(RequestLine {
            method: WireBytes::from(method),
            target: WireBytes::from(target),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes(Vec::new()),
        anomalies: Vec::new(),
        timing: Timing::starting(fixed_time()),
    }
}

fn send(
    host: &str,
    method: &str,
    target: &str,
    extra: &[(&str, &str)],
    body: Option<&str>,
) -> Replay {
    let mut extra = extra.to_vec();
    if body.is_some() {
        extra.push(("Content-Type", "application/x-www-form-urlencoded"));
    }
    Replay::replay(
        Message::Request {
            request: Box::new(request(method, target, host, &extra)),
            body: body.map(|b| b.as_bytes().to_vec()),
        },
        http(host),
        None,
    )
}

fn as_alice() -> Option<SessionRef> {
    // bn-2ife: --session
    Some(SessionRef::Named(alice_name()))
}

/// The profile POST as a browser recorded it: a token that is used up by
/// now, and the page it was posted from.
fn recorded_post(host: &str, referer: bool) -> Replay {
    let from = format!("http://{host}/app/profile");
    let extra: Vec<(&str, &str)> = if referer {
        vec![("Referer", from.as_str())]
    } else {
        Vec::new()
    };
    send(
        host,
        "POST",
        "/app/profile",
        &extra,
        Some(&format!("display_name=Alice+Two&csrf_token={STALE}")),
    )
}

fn status(sent: &SessionSent) -> Option<u16> {
    sent.replayed.hops.first().and_then(|h| h.status)
}

/// Logs alice in through the session: the login page (its token learned),
/// the login POST with a stale token (substituted), its redirect to the
/// profile page followed (the session's token learned from it).
async fn login(cx: &Cx, ctl: &Ctl) {
    let page = ctl
        .sender
        .send(
            cx,
            SessionRequest::new(send(APP, "GET", "/app/login", &[], None), as_alice()),
        )
        .await
        .expect("login page");
    assert_eq!(status(&page), Some(200));
    assert_eq!(page.csrf.learned, 1, "the login form's token");
    let mut post = send(
        APP,
        "POST",
        "/app/login",
        &[],
        Some("username=alice&password=alice-pass-1&csrf_token=stale&next=%2Fapp%2Fprofile"),
    );
    post.follow = 1;
    let sent = ctl
        .sender
        .send(cx, SessionRequest::new(post, as_alice()))
        .await
        .expect("login");
    assert_eq!(status(&sent), Some(302), "{sent:?}");
    assert_eq!(
        sent.replayed.hops.get(1).and_then(|h| h.status),
        Some(200),
        "the profile page, as alice"
    );
    assert_eq!(
        sent.csrf.refreshed,
        vec![CsrfEdit {
            name: "csrf_token".to_owned(),
            location: "form",
        }]
    );
}

fn counters() -> (u64, u64) {
    (
        state::counter("profile_update"),
        state::counter("csrf_refused"),
    )
}

fn tags(flow: &Flow) -> Vec<&str> {
    flow.annotations.tags.iter().map(String::as_str).collect()
}

fn target(flow: &Flow) -> String {
    flow.request
        .line
        .as_ref()
        .map_or_default(|l| String::from_utf8_lossy(&l.target.0).into_owned())
}

// ---- the tests ---------------------------------------------------------------------

#[test]
fn a_replayed_form_post_gets_the_fresh_token_and_fails_403_without_csrf_handling() {
    let _turn = crate::testbed_spa::turn();
    let before = counters();
    let ran = run(1, |cx, ctl| async move {
        login(&cx, &ctl).await;
        // The control: the same session (its cookie goes), CSRF handling
        // off for the token (the caller says it set it): 403.
        let options = SendOptions::default().set_by_caller(["csrf_token"]);
        let control = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(recorded_post(APP, true), as_alice()).with_options(options),
            )
            .await
            .expect("control");
        let recorded = control.replayed.hops[0].flow;
        // The replay of that recorded POST with the session's CSRF
        // handling: the token is refreshed and it succeeds.
        let mut replay = recorded_post(APP, true);
        replay.parent = recorded;
        let replayed = ctl
            .sender
            .send(&cx, SessionRequest::new(replay, as_alice()))
            .await
            .expect("replay");
        (control, replayed)
    });
    let (control, replayed) = &ran.out;
    let after = counters();
    assert_eq!(status(control), Some(403), "{control:?}");
    assert_eq!(control.csrf.refreshed, Vec::new());
    assert_eq!(status(replayed), Some(303), "{replayed:?}");
    assert_eq!(
        replayed.csrf.refreshed,
        vec![CsrfEdit {
            name: "csrf_token".to_owned(),
            location: "form",
        }]
    );
    assert_eq!(replayed.csrf.fetched, None, "the token was fresh");
    assert_eq!(replayed.csrf.note, None);
    assert_eq!(after.0 - before.0, 1, "one profile update");
    assert_eq!(after.1 - before.1, 1, "the control alone was refused");

    // The edit record: the replayed flow is tagged with the token's name
    // and location; the control is not; no flow tag holds a value.
    let flow = |id: Option<FlowId>| {
        ran.flows
            .iter()
            .find(|f| Some(f.id) == id)
            .expect("the flow")
    };
    let replay_flow = flow(replayed.replayed.hops[0].flow);
    assert!(
        tags(replay_flow).contains(&"csrf:form:csrf_token"),
        "{:?}",
        tags(replay_flow)
    );
    assert_eq!(replay_flow.parent, control.replayed.hops[0].flow);
    assert!(
        !tags(flow(control.replayed.hops[0].flow))
            .iter()
            .any(|t| t.starts_with("csrf:"))
    );
    for f in &ran.flows {
        assert!(
            !tags(f).iter().any(|t| t.contains("csrf-0")),
            "{:?}",
            tags(f)
        );
    }
    // The flows: login page, login POST and its redirect, control, replay.
    assert_eq!(ran.flows.len(), 5);
    assert_eq!(ran.units, 5);
}

#[test]
fn with_no_value_seen_the_source_page_is_fetched_once_first() {
    let _turn = crate::testbed_spa::turn();
    let before = counters();
    let ran = run(2, |cx, ctl| async move {
        login(&cx, &ctl).await;
        // Forget every token: the session has never seen a value.
        ctl.sessions
            .update(&alice_name(), |s| s.csrf = CsrfState::new())
            .expect("alice");
        // The Referer is the source: one GET of it, then the POST.
        let mut referenced = recorded_post(APP, true);
        referenced.tags.push("send-ref:csrf-member".to_owned());
        let fetched = ctl
            .sender
            .send(&cx, SessionRequest::new(referenced, as_alice()))
            .await
            .expect("send");
        // Forget again, no Referer and no recorded page: nothing to fetch.
        ctl.sessions
            .update(&alice_name(), |s| s.csrf = CsrfState::new())
            .expect("alice");
        let unknown = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(recorded_post(APP, false), as_alice()),
            )
            .await
            .expect("send");
        (fetched, unknown)
    });
    let (fetched, unknown) = &ran.out;
    let after = counters();
    assert_eq!(status(fetched), Some(303), "{fetched:?}");
    assert!(fetched.csrf.fetched.is_some());
    assert_eq!(fetched.csrf.note, None);
    assert_eq!(fetched.csrf.refreshed.len(), 1);
    assert_eq!(status(unknown), Some(403));
    assert_eq!(unknown.csrf.note, Some(UNKNOWN_SOURCE));
    assert_eq!(unknown.csrf.fetched, None);
    assert_eq!((after.0 - before.0, after.1 - before.1), (1, 1));

    // The fetch is one GET of the Referer, as alice, tagged, before the
    // POST; it spent one unit.
    let source = ran
        .flows
        .iter()
        .find(|f| Some(f.id) == fetched.csrf.fetched)
        .expect("the source flow");
    assert_eq!(target(source), "/app/profile");
    assert!(tags(source).contains(&SOURCE_TAG));
    assert!(
        tags(source).contains(&"send-ref:csrf-member"),
        "the charged source fetch must remain attributable to its referenced member: {:?}",
        tags(source)
    );
    assert_eq!(
        source
            .response
            .as_ref()
            .and_then(teapot_core::flow::Response::status),
        Some(200)
    );
    assert!(source.id < fetched.replayed.hops[0].flow.expect("flow"));
    // login page, login POST, its redirect, the fetch, the POST, the POST.
    assert_eq!(ran.flows.len(), 6);
    assert_eq!(ran.units, 6);
}

#[test]
fn parallel_posts_on_one_session_all_succeed() {
    for seed in [3, 4] {
        let _turn = crate::testbed_spa::turn();
        let before = counters();
        let ran = run(seed, |cx, ctl| async move {
            login(&cx, &ctl).await;
            let mut tasks = Vec::new();
            for _ in 0..PARALLEL {
                let sender = ctl.sender.clone();
                tasks.push(
                    cx.spawn(move |scx| async move {
                        // No Referer: a fetch uses the page the token was
                        // recorded from.
                        sender
                            .send(
                                &scx,
                                SessionRequest::new(recorded_post(APP, false), as_alice()),
                            )
                            .await
                    })
                    .expect("spawn"),
                );
            }
            let mut out = Vec::new();
            for mut task in tasks {
                out.push(task.join(&cx).await.expect("join").expect("sent"));
            }
            out
        });
        let after = counters();
        let statuses: Vec<Option<u16>> = ran.out.iter().map(status).collect();
        assert_eq!(statuses, vec![Some(303); PARALLEL], "seed {seed}");
        assert_eq!(after.0 - before.0, PARALLEL as u64, "seed {seed}");
        assert_eq!(after.1 - before.1, 0, "no stale token, seed {seed}");
        // The first used the token the login left; each later one fetched
        // the recorded source page once: N - 1 fetches.
        let fetches = ran.out.iter().filter(|s| s.csrf.fetched.is_some()).count();
        assert_eq!(fetches, PARALLEL - 1, "seed {seed}");
        assert!(ran.out.iter().all(|s| s.csrf.note.is_none()));
    }
}

#[test]
fn tokens_stay_inside_the_sessions_origins() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(5, |cx, ctl| async move {
        login(&cx, &ctl).await;
        let token = |ctl: &Ctl| {
            ctl.sessions
                .with(&alice_name(), |s| {
                    s.csrf
                        .get("csrftoken")
                        .map(|t| (t.value.clone(), t.spent, t.url.clone()))
                })
                .flatten()
        };
        let held = token(&ctl);
        // A page on another host cannot plant a token.
        let other_page = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(send(OTHER, "GET", "/app/login", &[], None), as_alice()),
            )
            .await
            .expect("other page");
        let after_page = token(&ctl);
        // A request to another host gets no token; the name is reported.
        let other_post = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(recorded_post(OTHER, true), as_alice()),
            )
            .await
            .expect("other post");
        let after_post = token(&ctl);
        (held, other_page, after_page, other_post, after_post)
    });
    let (held, other_page, after_page, other_post, after_post) = &ran.out;
    assert!(
        held.as_ref().is_some_and(|t| !t.1),
        "a fresh token after the login"
    );
    assert_eq!(status(other_page), Some(200));
    assert_eq!(other_page.csrf.learned, 0);
    assert_eq!(after_page, held, "not learned from another host");
    assert_eq!(other_post.csrf.refreshed, Vec::new());
    assert_eq!(other_post.csrf.fetched, None);
    let withheld = other_post.withheld.as_ref().expect("withheld");
    assert_eq!(withheld.names, vec!["csrf_token".to_owned()]);
    assert_eq!(withheld.reason, "session-origin");
    assert_eq!(after_post, held, "not handed out");
    let post_flow = ran
        .flows
        .iter()
        .find(|f| Some(f.id) == other_post.replayed.hops[0].flow)
        .expect("flow");
    assert!(!tags(post_flow).iter().any(|t| t.starts_with("csrf:")));
}

#[test]
fn tokens_are_written_to_the_session_row() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(6, |cx, ctl| async move {
        login(&cx, &ctl).await;
    });
    let alice = ran
        .sessions
        .iter()
        .find(|s| s.name == alice_name())
        .expect("row");
    let token = alice
        .csrf
        .get("csrftoken")
        .expect("the token, in project.db");
    assert_eq!(token.url, "http://app.example.test/app/profile");
    assert!(!token.spent);
    assert_eq!(token.source, "header:X-CSRF-Token");
    assert!(!token.value.is_empty());
}

#[test]
fn in_a_job_the_source_fetch_is_admitted_and_counted() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(7, |cx, ctl| async move {
        login(&cx, &ctl).await;
        ctl.sessions
            .update(&alice_name(), |s| s.csrf = CsrfState::new())
            .expect("alice");
        let handle = ctl
            .jobs
            .start(&cx, JobSpec::new("csrf-test", json!({})))
            .await
            .expect("job");
        let job = handle.job_ref();
        let mut post = recorded_post(APP, true);
        post.job = Some(job.id());
        let options = SendOptions::default().in_job(job.clone());
        let sent = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(post, as_alice()).with_options(options),
            )
            .await
            .expect("sent");
        let counters = job.counters();
        let _ = handle.finish(json!({}));
        (sent, counters)
    });
    let (sent, counters) = &ran.out;
    assert_eq!(status(sent), Some(303));
    assert!(sent.csrf.fetched.is_some());
    // The fetch was admitted and settled in the job (the POST itself is
    // the caller's to admit).
    assert_eq!(counters.sent, 1, "{counters:?}");
    assert_eq!(counters.refused, 0);
    let source = ran
        .flows
        .iter()
        .find(|f| Some(f.id) == sent.csrf.fetched)
        .expect("source flow");
    assert!(tags(source).contains(&SOURCE_TAG));
}

/// bn-29t8: every sender in a job holds its admission (a turn and a slot of
/// the per-host limiter) while it sends, so the source fetch inside the
/// send must not wait for a second turn. The scan's shape: a timing hold
/// queued on the host waits for the POST's slot to drain and stops every
/// new turn meanwhile; a fetch that asked the limiter again waited for the
/// hold, the hold for the POST, until the job's time budget (`scan start
/// --methods all --session` stopped sending after a login POST).
#[test]
fn a_source_fetch_inside_an_admitted_send_takes_no_second_turn() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(9, |cx, ctl| async move {
        login(&cx, &ctl).await;
        ctl.sessions
            .update(&alice_name(), |s| s.csrf = CsrfState::new())
            .expect("alice");
        let handle = ctl
            .jobs
            .start(
                &cx,
                JobSpec::new("csrf-test", json!({})).max_time(Duration::from_secs(120)),
            )
            .await
            .expect("job");
        let job = handle.job_ref();
        let target = RequestTarget::new("http", APP, 80);
        // The POST's own admission, as every sender in a job takes it.
        let admission = job.admit(&cx, "POST", &target).await.expect("admitted");
        // A timing check of another pipeline asks for the host: its hold
        // drains, holding every new turn, until the POST's slot is free.
        let (holder, at) = (job.clone(), target.clone());
        let mut hold = cx
            .spawn(move |tcx| async move {
                holder
                    .timing_lane(&tcx, "timing", &at, Duration::from_secs(1))
                    .await
                    .map(drop)
                    .is_ok()
            })
            .expect("spawn");
        asupersync::time::sleep(cx.now(), Duration::from_millis(10)).await;
        let mut post = recorded_post(APP, true);
        post.job = Some(job.id());
        let options = SendOptions::default().in_job(job.clone());
        let sent = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(post, as_alice()).with_options(options),
            )
            .await
            .expect("sent");
        admission.sent();
        let granted = hold.join(&cx).await.expect("join");
        let ending = job.ending();
        let counters = job.counters();
        let _ = handle.finish(json!({}));
        (sent, granted, ending, counters)
    });
    let (sent, granted, ending, counters) = &ran.out;
    assert_eq!(ending, &None, "the job did not run out its time");
    assert_eq!(status(sent), Some(303), "{sent:?}");
    assert!(sent.csrf.fetched.is_some(), "{sent:?}");
    assert_eq!(sent.csrf.note, None);
    assert!(
        *granted,
        "the timing hold was granted once the POST settled"
    );
    // The fetch and the POST, both counted in the job.
    assert_eq!(counters.sent, 2, "{counters:?}");
}

/// bn-29t8 (review cr-1cix62): only a fetch to the caller's own host borrows
/// the slot the caller holds. A source page on another host of a
/// multi-origin session takes its ordinary turn there: it waits behind a
/// timing hold on that host and goes when the hold ends, and the hold, which
/// drains only its own host, is not held up by the POST's slot on the app.
#[test]
fn a_cross_host_source_fetch_waits_for_its_own_hosts_turn() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(10, |cx, ctl| async move {
        login(&cx, &ctl).await;
        let source = format!("http://{OTHER}/app/profile");
        ctl.sessions
            .update(&alice_name(), |s| {
                s.set_origins(vec![
                    OriginPattern::parse(&format!("http://{APP}")).expect("origin"),
                    OriginPattern::parse(&format!("http://{OTHER}")).expect("origin"),
                ])
                .expect("origins");
                let mut token = s.csrf.get("csrftoken").expect("token").clone();
                token.spent = true;
                token.url.clone_from(&source);
                s.csrf.set("csrftoken", token).expect("set");
            })
            .expect("alice");
        let handle = ctl
            .jobs
            .start(
                &cx,
                JobSpec::new("csrf-test", json!({})).max_time(Duration::from_secs(120)),
            )
            .await
            .expect("job");
        let job = handle.job_ref();
        let id = job.id();
        // The POST's own admission on the app.
        let app = RequestTarget::new("http", APP, 80);
        let admission = job.admit(&cx, "POST", &app).await.expect("admitted");
        // A timing hold on the source host, granted at once (nothing is in
        // flight there), let go after 5 s.
        let other = RequestTarget::new("http", OTHER, 80);
        let lane = job
            .timing_lane(&cx, "timing", &other, Duration::from_secs(60))
            .await
            .expect("the hold on the source host");
        let released = Arc::new(AtomicBool::new(false));
        let (jobs, flag) = (ctl.jobs.clone(), Arc::clone(&released));
        let mut holder = cx
            .spawn(move |tcx| async move {
                asupersync::time::sleep(tcx.now(), Duration::from_secs(2)).await;
                let stall = jobs.stall_of(id, Duration::from_secs(1));
                asupersync::time::sleep(tcx.now(), Duration::from_secs(3)).await;
                flag.store(true, Ordering::SeqCst);
                drop(lane);
                stall
            })
            .expect("spawn");
        let mut post = recorded_post(APP, true);
        post.job = Some(id);
        let options = SendOptions::default().in_job(job.clone());
        let sent = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(post, as_alice()).with_options(options),
            )
            .await
            .expect("sent");
        let after_hold = released.load(Ordering::SeqCst);
        admission.sent();
        let stall = holder.join(&cx).await.expect("join");
        let ending = job.ending();
        let counters = job.counters();
        let _ = handle.finish(json!({}));
        (sent, after_hold, stall, ending, counters)
    });
    let (sent, after_hold, stall, ending, counters) = &ran.out;
    assert_eq!(ending, &None, "the job did not run out its time");
    assert!(
        *after_hold,
        "the source GET waited for the hold on its own host"
    );
    let stall = stall.as_ref().expect("the fetch waited at 2 s");
    assert_eq!(stall.waits.len(), 1, "{stall:?}");
    assert!(
        stall.waits[0].starts_with(&format!("1 request waits for a turn on http://{OTHER}:80")),
        "{stall:?}"
    );
    let fetched = sent.csrf.fetched.expect("the source page was fetched");
    let flow = ran
        .flows
        .iter()
        .find(|f| f.id == fetched)
        .expect("source flow");
    assert!(tags(flow).contains(&SOURCE_TAG));
    assert_eq!(
        flow.destination.as_ref().map(|d| d.host.as_str()),
        Some(OTHER)
    );
    // The fetch and the POST, both counted in the job.
    assert_eq!(counters.sent, 2, "{counters:?}");
}

#[test]
fn a_refused_source_fetch_still_sends_and_says_not_refreshed() {
    let _turn = crate::testbed_spa::turn();
    let before = counters();
    let ran = run(8, |cx, ctl| async move {
        login(&cx, &ctl).await;
        // The recorded source page is out of scope now: the fetch is
        // refused (no unit), the POST goes as it was.
        ctl.sessions
            .update(&alice_name(), |s| {
                let mut token = s.csrf.get("csrftoken").expect("token").clone();
                token.spent = true;
                token.url = "http://out-of-scope.example.test/app/profile".to_owned();
                s.csrf.set("csrftoken", token).expect("set");
            })
            .expect("alice");
        ctl.sender
            .send(
                &cx,
                SessionRequest::new(recorded_post(APP, true), as_alice()),
            )
            .await
            .expect("sent")
    });
    let after = counters();
    assert_eq!(status(&ran.out), Some(403));
    assert_eq!(ran.out.csrf.note, Some(NOT_REFRESHED));
    assert_eq!(ran.out.csrf.fetched, None);
    assert_eq!((after.0 - before.0, after.1 - before.1), (0, 1));
    // login page, login POST, its redirect, the POST: the refused fetch
    // made no flow and spent no unit.
    assert_eq!(ran.flows.len(), 4);
    assert_eq!(ran.units, 4);
}
