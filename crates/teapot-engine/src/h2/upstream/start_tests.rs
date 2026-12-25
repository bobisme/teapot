//! bn-1wv04, th-1azwzb: a stream whose first `HEADERS` write waits decides
//! the scope again at each poll until the connection has taken a byte. The
//! product's TLS never waits there (`tests/lab/h2_scope_change.rs`), so the
//! connection here is a script: its peer answers each request it has whole.

use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::pin::Pin;
use std::task::{Context, Waker};

use asupersync::http::h2::Frame;
use asupersync::http::h2::frame::SettingsFrame;
use asupersync::io::ReadBuf;
use asupersync::time::sleep;
use teapot_core::flow::connection::Scheme;
use teapot_core::flow::{ConnectionFacts, Destination, Origin};
use teapot_core::names::canonical::canonicalize_authority;
use teapot_core::scope::{Scope, ScopeEntry};
use time::OffsetDateTime;

use super::*;
use crate::allocator::{Allocator, Draw, SpendOn, StateDirSpender};
use crate::clock::Clock;
use crate::gate::scope::raw_requests;
use crate::gate::{Gate, GateSettings};
use crate::pipeline::gate::GateQuery;
use crate::pipeline::provenance::FlowProvenance;
use crate::stop::{StopController, Work, WorkKind};

const HOST: &str = "app.example.test";
const SHORT: Duration = Duration::from_secs(5);
const HEADERS: u8 = 1;
const PASS: &str = r#"
format = 1
id = "h2-start"
name = "h2 start"
[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2030-01-01T00:00:00Z"
valid_until = "2030-01-02T00:00:00Z"
revoked = false
[[destination]]
label = "app"
address = "192.0.2.36"
protocol = "tcp"
ports = 443
names = ["app.example.test"]
[ceilings]
requests = 100
"#;

#[derive(Debug)]
struct Noon;

impl Clock for Noon {
    fn now_utc(&self) -> OffsetDateTime {
        time::macros::datetime!(2030-01-01 12:00 UTC)
    }

    fn monotonic(&self) -> Duration {
        Duration::ZERO
    }
}

#[derive(Default)]
struct Wire {
    input: VecDeque<u8>,
    written: Vec<u8>,
    /// Stream 3's `HEADERS`: how much of it is taken before the connection
    /// takes no more.
    room: usize,
    blocked: bool,
    /// Polls that waited.
    waits: usize,
    /// The `HEADERS` being written: its stream and what is left of it.
    head: Option<(u8, usize)>,
    /// The peer has these requests whole. Stream 1 gets no answer.
    whole: Vec<u8>,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

#[derive(Clone, Default)]
struct Script(Arc<Mutex<Wire>>);

impl Script {
    fn wake(&self) {
        let writer = locked(&self.0).writer.take();
        writer.expect("a write waits").wake();
    }
}

impl AsyncRead for Script {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut wire = locked(&self.0);
        if wire.input.is_empty() {
            wire.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        while buf.remaining() > 0
            && let Some(byte) = wire.input.pop_front()
        {
            buf.put_slice(&[byte]);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Script {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut wire = locked(&self.0);
        if wire.head.is_none() && bytes.get(3) == Some(&HEADERS) {
            wire.head = Some((bytes[8], bytes.len()));
        }
        let mut n = bytes.len();
        if wire.blocked && matches!(wire.head, Some((3, _))) {
            n = n.min(wire.room);
            wire.room -= n;
            if n == 0 {
                wire.waits += 1;
                wire.writer = Some(cx.waker().clone());
                return Poll::Pending;
            }
        }
        wire.written.extend_from_slice(&bytes[..n]);
        if let Some((stream, left)) = wire.head {
            wire.head = (left > n).then_some((stream, left - n));
            if left == n {
                wire.whole.push(stream);
                if stream != 1 {
                    // `:status: 200`, END_STREAM and END_HEADERS.
                    let answer = [0, 0, 1, HEADERS, 5, 0, 0, 0, stream, 0x88];
                    wire.input.extend(answer);
                    if let Some(reader) = wire.reader.take() {
                        reader.wake();
                    }
                }
            }
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn only(paths: &[&str]) -> Scope {
    let mut scope = Scope::default();
    for path in paths {
        let entry = ScopeEntry::parse(HOST).and_then(|entry| entry.with_path(path));
        assert_eq!(scope.add(entry.expect("entry")), Ok(true));
    }
    scope
}

/// `GET path`, checked against the scope now, with one reserved unit.
async fn request(
    cx: &Cx,
    gate: &Gate,
    allocator: &Allocator,
    path: &str,
) -> (Request, Authorization) {
    let raw = format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\n\r\n");
    let request = raw_requests(raw.as_bytes(), Noon.now_utc())
        .expect("request")
        .remove(0);
    let query = GateQuery {
        request: &request,
        destination: &Destination {
            scheme: Scheme::Https,
            host: HOST.to_owned(),
            port: 443,
        },
        provenance: &FlowProvenance::originated(Origin::Replay, None),
        facts: &ConnectionFacts::default(),
    };
    let permit = gate.permit_h2(&query, HOST.as_bytes()).expect("in scope");
    let unit = allocator.reserve(cx, Draw::one()).await.expect("a unit");
    let key = PoolKey {
        scheme: Scheme::Https,
        host: canonicalize_authority(HOST.as_bytes()).expect("host"),
        port: 443,
        addr: "192.0.2.36:443".parse().expect("address"),
        destination: Some("app".to_owned()),
        tls: None,
        h2_authority: Some(HOST.to_owned()),
        proxy: None,
        lane: crate::browser::gate::Lane::Ungated,
    };
    let sends = Request {
        headers: request_headers(&request, Scheme::Https).expect("fields"),
        body: Bytes::new(),
        trailers: Headers::default(),
        streaming: false,
    };
    let auth = Authorization {
        key,
        connection: ConnectionAdmission::Prepared,
        stream: StreamAdmission {
            permit,
            ticket: None,
            unit: Some(unit),
            charge_required: true,
            recheck: None,
            clearance: None,
        },
    };
    (sends, auth)
}

/// The gate and the budget that admit a test's requests.
pub(super) struct Admissions {
    gate: Gate,
    allocator: Allocator,
    stop: StopController,
}

impl Admissions {
    pub(super) fn new(dir: &std::path::Path) -> Self {
        let pass = dir.join("h2-start.pass.toml");
        std::fs::write(&pass, PASS).expect("write");
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let clock: SharedClock = Arc::new(Noon);
        let gate = Gate::bound(
            hallpass::load(&pass).expect("load"),
            GateSettings::default(),
            clock.clone(),
        );
        gate.scope().replace(only(&["/*"]));
        let stop = StopController::new(gate.clone(), clock.clone());
        let spender = Arc::new(StateDirSpender(hallpass::StateDir::new(dir.join("state"))));
        let allocator = Allocator::with(&gate, &stop, &clock, spender, SpendOn::Caller);
        Self {
            gate,
            allocator,
            stop,
        }
    }

    pub(super) async fn request(&self, cx: &Cx, path: &str) -> (Request, Authorization) {
        request(cx, &self.gate, &self.allocator, path).await
    }

    pub(super) fn race_ticket(&self) -> Ticket {
        let work = Work::new(WorkKind::Replay, "race");
        self.stop.admit(work).expect("ticket")
    }
}

pub(super) fn noon() -> SharedClock {
    Arc::new(Noon)
}

/// What the tests drive: a connection to a script, in scope for every path.
struct Rig {
    gate: Gate,
    stop: StopController,
    allocator: Allocator,
    wire: Script,
    conn: Connection,
}

impl Rig {
    fn new(cx: &Cx, dir: &std::path::Path) -> Self {
        let Admissions {
            gate,
            allocator,
            stop,
        } = Admissions::new(dir);
        let wire = Script::default();
        for settings in [SettingsFrame::new(Vec::new()), SettingsFrame::ack()] {
            let raw = crate::h2::raw::encode(&Frame::Settings(settings)).expect("SETTINGS");
            locked(&wire.0).input.extend(raw.bytes().iter());
        }
        let conn = Connection::spawn(cx, wire.clone(), Limits::default(), noon(), SHORT * 20)
            .expect("owner");
        Self {
            gate,
            stop,
            allocator,
            wire,
            conn,
        }
    }

    async fn request(&self, cx: &Cx, path: &str) -> (Request, Authorization) {
        request(cx, &self.gate, &self.allocator, path).await
    }
}

fn run<F, Fut>(test: F)
where
    F: FnOnce(Cx, Rig) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let dir = tempfile::tempdir().expect("tempdir");
    let lab = teapot_lab::driver::Lab::new("h2-start").workers(2);
    lab.run(7, move |cx| async move {
        let rig = Rig::new(&cx, dir.path());
        test(cx, rig).await;
    });
}

/// Opens `/first`, which is never answered, then `/second`, whose `HEADERS`
/// wait once the connection has taken `room` bytes of them. The scope changes
/// to `next` and the write goes on.
fn second_waits(room: usize, next: &'static [&'static str], sent: bool) {
    run(move |cx, rig| async move {
        let Rig {
            gate,
            allocator,
            wire,
            conn,
            ..
        } = &rig;
        let (first, auth) = rig.request(&cx, "/first").await;
        let mut first = conn
            .open(&cx, first, auth, SHORT, None)
            .await
            .expect("first");
        {
            let mut wire = locked(&wire.0);
            assert_eq!(wire.whole, [1]);
            (wire.blocked, wire.room) = (true, room);
        }
        let (second, auth) = rig.request(&cx, "/second").await;
        let opener = conn.clone();
        let mut second = cx
            .spawn(move |cx: Cx| async move { opener.open(&cx, second, auth, SHORT, None).await })
            .expect("spawn");
        let settle = Duration::from_millis(10);
        sleep(cx.now(), settle).await;
        // Polled again while it still waits, and still in scope.
        wire.wake();
        sleep(cx.now(), settle).await;
        assert_eq!(locked(&wire.0).waits, 2, "it waits, twice polled");
        let before = locked(&wire.0).written.len();

        gate.scope().replace(only(next));
        locked(&wire.0).blocked = false;
        wire.wake();
        let second = second.join(&cx).await.expect("second");
        let status = allocator.status().expect("a ceiling");
        assert_eq!(status.handed, 2, "one unit each: {status:?}");
        if sent {
            let mut second = second.expect("sent");
            assert!(matches!(second.next(&cx).await, ResponseEvent::Head(..)));
            assert_eq!(locked(&wire.0).whole, [1, 3], "sent once");
            assert!(conn.accepts_streams());
        } else {
            let refused = second.err().expect("refused");
            let Failure::Gate(refusal) = &refused else {
                panic!("{refused:?}");
            };
            assert_eq!(refusal.code(), "out-of-scope");
            sleep(cx.now(), settle).await;
            {
                let wire = locked(&wire.0);
                assert_eq!(wire.written.len(), before, "nothing of it was written");
                assert_eq!(wire.whole, [1]);
            }
            assert!(!conn.accepts_streams(), "the connection has ended");
            let end = first.next(&cx).await;
            assert!(matches!(end, ResponseEvent::End(Err(Failure::Unknown(_)))));
        }
        drop(first);
    });
}

#[test]
fn a_stream_whose_headers_wait_is_not_sent_once_its_path_leaves_the_scope() {
    second_waits(0, &["/first"], false);
}

#[test]
fn a_stream_whose_headers_wait_is_sent_once_while_it_stays_in_scope() {
    second_waits(0, &["/first", "/second"], true);
}

/// It has started, so it finishes: cut there, the peer would have a piece.
#[test]
fn a_stream_whose_headers_are_partly_taken_is_sent_after_the_change() {
    second_waits(5, &["/first"], true);
}

/// A race whose second member waits there is refused whole.
#[test]
fn a_race_whose_headers_wait_is_refused_once_a_path_leaves_the_scope() {
    run(|cx, rig| async move {
        locked(&rig.wire.0).blocked = true;
        let requests = vec![
            rig.request(&cx, "/first").await,
            rig.request(&cx, "/second").await,
        ];
        let ticket = rig
            .stop
            .admit(Work::new(WorkKind::Replay, "race"))
            .expect("ticket");
        let conn = rig.conn.clone();
        let mut race =
            cx.spawn(move |cx: Cx| async move {
                conn.race(&cx, requests, Arc::new(ticket), SHORT).await
            })
            .expect("spawn");
        sleep(cx.now(), Duration::from_millis(10)).await;
        let before = locked(&rig.wire.0).written.len();
        assert_eq!(locked(&rig.wire.0).waits, 1);

        rig.gate.scope().replace(only(&["/first"]));
        locked(&rig.wire.0).blocked = false;
        rig.wire.wake();
        let refused = race.join(&cx).await.expect("race").err();
        assert!(matches!(refused, Some(Failure::Gate(_))), "{refused:?}");
        sleep(cx.now(), Duration::from_millis(10)).await;
        assert_eq!(locked(&rig.wire.0).written.len(), before);
        assert_eq!(locked(&rig.wire.0).whole, [1], "without END_STREAM");
        assert!(!rig.conn.accepts_streams(), "the connection has ended");
    });
}
