//! Lab tests of the timing lane's measurement (`ctx:timing`,
//! `teapot_engine::scan::timing`). Owner: bn-bgg0 (M5,
//! notes/m5-layout.md).
//!
//! Two kinds of test:
//!
//! - **Simulated hosts over seeds** (no engine, no time passes): the
//!   measurement the engine drives, fed by the testbed's own jitter
//!   sequence (`race::jitter_ms`, 100 to 400 ms whatever the payload) and
//!   its own sleeper reading (`race::injected_sleep`) with a seeded network
//!   jitter on top, over 100 seeds each.
//! - **A real engine** (`engine::run`, as `check_ctx.rs` runs it) with a
//!   scan job and [`run_active`] as a scan calls it, against the testbed
//!   (its sleeper and its jitter endpoint) and against a small peer here on
//!   loopback that records when each request arrived and when its answer
//!   began, so exclusivity and the lane's release are read at the peer.
//!   Exclusivity is read in accept order (bn-3h1n): at each accept, the
//!   connections still in flight (no answer begun, and no close from the
//!   client by the kernel's `POLLRDHUP`), never from when a peer thread got
//!   round to stamping a close.
//!   Delays are hundreds of milliseconds and the proxy's response timeout
//!   is 2 s, so a hostile peer ends a probe within 3 s. Nothing asserts on
//!   how fast this machine is: the verdicts and the request counts at the
//!   peer, and the order of the peer's own records.
//!
//!   bn-2wsm: a verdict read from wall-clock answer times under load is
//!   asserted only where the test is about the measurement itself. Where it
//!   is about a screen's fast answer or a hostile peer, the check asks for
//!   delays far past what load adds (`lab.screened-far`, `lab.hostile`,
//!   `lab.host`), so the verdict has one reading; where it is about the
//!   lane, the tests assert what reached the peer and in what order, for
//!   any verdict. A peer that dies keeps its port held (`RefusedPort`).

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, Confirmation};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_core::flow::FlowId;
use teapot_core::points::{self, Location, Parts, extract};
use teapot_core::scan::{FlowInput, FlowMeta, Options as PlanOptions, Profile, ScanPlan};
use teapot_core::shape::{Input, Shape};
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::jobs::{JobCounters, JobSpec, JobState};
use teapot_engine::lua::ops::check::{ActiveOutcome, ActiveRun, ActiveTarget, run_active};
use teapot_engine::lua::ops::flows;
use teapot_engine::scan::timing::{
    BASE_PROBES, Measurement, Outcome, PROBES, Probe, Verdict, hold_for,
};
use teapot_engine::stop::JobId as StopJobId;
use teapot_lua::error::ErrorKind;
use teapot_lua::ops::{JobError, OpValue};
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_test_support::refused::{RefusedPort, refusable_listener};
use teapot_test_support::shadow::tcp_v4_shadowed;
use teapot_test_support::sock::bounded_within;
use teapot_testbed::endpoints::app::race::{injected_sleep, jitter_ms, seed_for};
use teapot_testbed::server::Testbed;

/// A hang guard for every wait in this file, not a performance bound.
const GUARD: Duration = Duration::from_secs(90);

/// The proxy's response timeout in the lab's config: the longest a timing
/// probe waits for its answer.
const CAP: Duration = Duration::from_secs(2);

const MS: Duration = Duration::from_millis(1);

// ---- Simulated hosts over a hundred seeds ------------------------------------------

/// Drives one measurement against a simulated host: `answer(i, probe)` is
/// the answer time of the `i`th request.
fn simulate(
    delays: [Duration; 2],
    seed: u64,
    mut answer: impl FnMut(u64, Probe) -> Duration,
) -> (Verdict, u32) {
    let mut m = Measurement::new(delays, seed, PROBES);
    let mut i = 0;
    while let Some(probe) = m.next_probe() {
        m.record(answer(i, probe), false);
        i += 1;
    }
    (m.verdict(), m.sent())
}

/// The testbed sleeper's delay for a payload, as its handler reads `q`.
fn sleeper(payload: &str) -> Duration {
    let escaped: String = payload
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'(' | b')' | b'.' | b'-' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect();
    injected_sleep(&escaped).unwrap_or_default()
}

#[test]
fn the_testbed_jitter_never_confirms_over_a_hundred_seeds_and_the_sleeper_always_does() {
    // What checks ask for (bn-3v0p, bn-1stm), and delays as tight as the
    // jitter itself.
    let realistic = [
        ("x' AND SLEEP(3)-- ", 3_000 * MS),
        ("x' AND SLEEP(6)-- ", 6_000 * MS),
    ];
    let tight = [
        ("x' AND SLEEP(0.2)-- ", 200 * MS),
        ("x' AND SLEEP(0.4)-- ", 400 * MS),
    ];
    // The lab's own (`DELAYS`).
    let lab = [
        ("x' AND SLEEP(0.5)-- ", 500 * MS),
        ("x' AND SLEEP(1)-- ", 1_000 * MS),
    ];
    let mut inconclusive = 0;
    for seed in 0..100_u64 {
        let jitter_seed = seed_for("jitter") ^ seed;
        for set in [realistic, tight, lab] {
            let delays = [set[0].1, set[1].1];
            // The jitter endpoint: 100 to 400 ms, whatever the payload.
            let (v, _) = simulate(delays, seed, |i, _| {
                Duration::from_millis(jitter_ms(jitter_seed, i))
            });
            assert_ne!(
                v.outcome,
                Outcome::Confirmed,
                "seed {seed}: the jitter confirmed: {}",
                v.message
            );
            inconclusive += u32::from(v.outcome == Outcome::Inconclusive);
            // The sleeper: its own reading of the payload, plus a seeded
            // network jitter: the whole of the testbed's for the realistic
            // delays, a tenth of it for the short ones (a sleeper behind
            // 300 ms of jitter cannot be told at 200 ms, and says so).
            let scale = if set == realistic { 1 } else { 10 };
            let (v, sent) = simulate(delays, seed, |i, probe| {
                let asked = match probe {
                    Probe::Control => Duration::ZERO,
                    Probe::Delay(d) => sleeper(set[d].0),
                };
                asked + Duration::from_millis(jitter_ms(jitter_seed, i) / scale)
            });
            assert_eq!(
                v.outcome,
                Outcome::Confirmed,
                "seed {seed}: the sleeper did not confirm: {}",
                v.message
            );
            assert_eq!(sent, BASE_PROBES, "seed {seed}");
        }
    }
    // The tight delays sit inside the jitter's spread: most of them are
    // ruled out by the spread before a delay payload is sent.
    assert!(inconclusive > 50, "{inconclusive}");
}

#[test]
fn the_sleepers_reading_is_the_one_the_simulation_uses() {
    assert_eq!(sleeper("x' AND SLEEP(0.2)-- "), 200 * MS);
    assert_eq!(sleeper("x' AND SLEEP(6)-- "), 6_000 * MS);
    assert_eq!(sleeper("x"), Duration::ZERO);
}

// ---- A peer that records what overlapped -------------------------------------------

/// One request the peer read: when its head was read and when its answer
/// began (before the answer's bytes, so a request that only follows the
/// answer always starts later), and (bn-3h1n) its connection's place in
/// the accept order and the connections still in flight when it was
/// accepted. Overlap is read from those ([`assert_alone`]), never from a
/// stamp a peer thread takes when it gets round to it.
#[derive(Debug, Clone)]
pub struct Visit {
    /// Its place in the peer's log.
    pub n: usize,
    pub q: String,
    /// Its connection, in accept order.
    pub conn: usize,
    /// The connections in flight when it was accepted ([`Conn::in_flight`]).
    pub during: Vec<usize>,
    /// The peer answered with the bot-protection challenge (bn-1b46's
    /// switch, as the testbed's WAF switch answers).
    pub challenged: bool,
    pub start: Instant,
    pub answered: Option<Instant>,
}

/// One connection the peer accepted (bn-3h1n).
struct Conn {
    /// A second handle on it, only to poll for the client's close; dropped
    /// when its thread is done, so the peer's own close is never held up.
    watch: Option<TcpStream>,
    /// The peer began its answer (the client waits for it before it goes
    /// on), or is done with the connection.
    over: bool,
}

impl Conn {
    /// In flight: the peer has not begun its answer and the client has not
    /// closed it. The close is read from the kernel (`POLLRDHUP`: the FIN
    /// arrived, whatever is still unread), so a peer thread that has not
    /// yet read to the end of the stream does not keep it in flight.
    fn in_flight(&self) -> bool {
        !self.over && self.watch.as_ref().is_some_and(|s| !closed_by_client(s))
    }
}

fn closed_by_client(stream: &TcpStream) -> bool {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let mut fds = [PollFd::new(stream, PollFlags::RDHUP)];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    match poll(&mut fds, Some(&now)) {
        Ok(_) => fds[0]
            .revents()
            .intersects(PollFlags::RDHUP | PollFlags::HUP | PollFlags::ERR),
        Err(_) => true,
    }
}

#[derive(Default)]
struct Log {
    conns: Vec<Conn>,
    visits: Vec<Visit>,
}

/// A loopback HTTP/1.1 peer, one request per connection. `q` decides:
/// `!hang...` never answers (until the client goes), `!drip...` sends a
/// head and one body byte every 100 ms for ever, `!cut...` sends a head
/// promising 100 bytes, three of them, and closes; anything else answers
/// after the `SLEEP(n)` it holds (at most 10 s).
pub struct Peer {
    addr: SocketAddr,
    log: Arc<Mutex<Log>>,
    done: Arc<AtomicBool>,
    /// The accept thread. A peer that died hands back the port it holds
    /// (bn-2wsm), so the port stays held until the peer is dropped.
    accept: Option<JoinHandle<Option<RefusedPort>>>,
    /// The port a dead peer holds, taken from the accept thread by
    /// `wait_dead`. Kept here so it is held until the peer is dropped.
    held: Option<RefusedPort>,
    rule: Arc<Mutex<Rule>>,
}

/// How the peer answers a request (bn-34b72).
#[derive(Clone, PartialEq, Eq)]
pub enum Reply {
    /// Its page, as `q` says.
    Page,
    /// The bot-protection challenge.
    Challenge,
    /// A 403 with this HTML page.
    Forbidden(&'static str),
    /// Half an answer: it closes the connection.
    Cut,
}

/// The reply to a request, by its target and its whole head.
pub type Rule = Arc<dyn Fn(&str, &str) -> Reply + Send + Sync>;

impl Peer {
    /// bn-34b72: from now on the peer answers by `rule` (after the flows to
    /// scan were captured).
    pub fn answer_by(&self, rule: impl Fn(&str, &str) -> Reply + Send + Sync + 'static) {
        *self.rule.lock().unwrap_or_else(PoisonError::into_inner) = Arc::new(rule);
    }

    fn start() -> Self {
        Self::start_with(Duration::ZERO, false, None, 1.0, None)
    }

    /// bn-36jp: a peer that sleeps `scale` times the `SLEEP(n)` a request
    /// holds (a screen of `SLEEP(2)` at 0.1 answers in 200 ms: fast).
    pub fn start_scaled(scale: f64) -> Self {
        Self::start_with(Duration::ZERO, false, None, scale, None)
    }

    /// bn-1ii1: like `start_scaled`, and every request also takes at least
    /// `hold`, so ordinary requests of a concurrent scan overlap for sure
    /// instead of by luck of scheduling.
    pub fn start_scaled_holding(scale: f64, hold: Duration) -> Self {
        Self::start_with(hold, false, None, scale, None)
    }

    /// A peer that answers every request after `delay` (bn-1b46: the scan's
    /// endpoints take long enough to overlap, read in accept order).
    pub fn start_with_delay(delay: Duration) -> Self {
        Self::start_with(delay, false, None, 1.0, None)
    }

    /// bn-3m6r: a peer that stops listening for good once it has accepted
    /// `after` connections (its process died): later connects are refused.
    pub fn start_dying(after: usize) -> Self {
        Self::start_with(Duration::ZERO, false, Some(after), 1.0, None)
    }

    /// A peer that answers every request after `delay` with the
    /// bot-protection challenge (bn-1b46: a host that challenges from the
    /// first request, so the scan's three blocked answers in a row stop it).
    pub fn start_challenging(delay: Duration) -> Self {
        Self::start_with(delay, true, None, 1.0, None)
    }

    /// bn-8ejx: like `start_scaled`, and every answer is also late by a
    /// seeded amount of 0 to `max_ms` ms (the same seed gives the same
    /// lateness for the same arrival number).
    pub fn start_jittered(scale: f64, seed: u64, max_ms: u64) -> Self {
        Self::start_with(
            Duration::ZERO,
            false,
            None,
            scale,
            Some(Jitter { seed, max_ms }),
        )
    }

    fn start_with(
        delay: Duration,
        challenge: bool,
        die_after: Option<usize>,
        scale: f64,
        jitter: Option<Jitter>,
    ) -> Self {
        // A peer that will die needs a listener that can turn into a held,
        // refusing port (bn-2wsm).
        //
        // Both hold the `[::1]` side of the port while they live (a scan's
        // host is also reached as `localhost`, bn-yi2fj).
        let listener = if die_after.is_some() {
            refusable_listener()
        } else {
            Ok(tcp_v4_shadowed())
        }
        .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let log = Arc::new(Mutex::new(Log::default()));
        let done = Arc::new(AtomicBool::new(false));
        let (l, d) = (Arc::clone(&log), Arc::clone(&done));
        let rule: Rule = if challenge {
            Arc::new(|_, _| Reply::Challenge)
        } else {
            Arc::new(|_, _| Reply::Page)
        };
        let rule = Arc::new(Mutex::new(rule));
        let rules = Arc::clone(&rule);
        let accept = std::thread::spawn(move || {
            let mut accepted = 0_usize;
            loop {
                let stream = listener.accept().map(|(stream, _)| stream);
                if d.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                // What was in flight when this connection came: decided
                // here, in accept order, before any thread serves it.
                let conn = {
                    let mut log = l.lock().unwrap_or_else(PoisonError::into_inner);
                    let during: Vec<usize> = (0..log.conns.len())
                        .filter(|&c| log.conns[c].in_flight())
                        .collect();
                    log.conns.push(Conn {
                        watch: stream.try_clone().ok(),
                        over: false,
                    });
                    (log.conns.len() - 1, during)
                };
                let l = Arc::clone(&l);
                let rule = Arc::clone(&rules.lock().unwrap_or_else(PoisonError::into_inner));
                std::thread::spawn(move || {
                    serve(stream, &l, conn, delay, &rule, scale, jitter);
                });
                accepted += 1;
                if die_after.is_some_and(|n| accepted >= n) {
                    // The peer dies: the port refuses from here on, and it
                    // is held (bound, not listening), not freed for another
                    // process to bind (bn-2wsm, as bn-7cy2).
                    return Some(RefusedPort::replacing(listener).expect("hold the port"));
                }
            }
            None
        });
        Self {
            addr,
            log,
            done,
            accept: Some(accept),
            held: None,
            rule,
        }
    }

    /// Waits until a peer made by `start_dying` is dead: its accept thread
    /// has taken its last connection and closed the listener (bn-2nws8).
    ///
    /// A connect that races the close can be reset instead of refused: it
    /// completed its handshake in the listener's backlog, and closing the
    /// listener resets what is queued there. Only after this returns is the
    /// listener closed, so every connect after it is refused, and nothing
    /// else.
    ///
    /// # Panics
    ///
    /// When the peer was not made by `start_dying`, or its accept thread
    /// panicked.
    pub fn wait_dead(&mut self) {
        let accept = self.accept.take().expect("the peer is still alive");
        let held = accept.join().expect("the accept thread");
        self.held = Some(held.expect("a peer made by start_dying"));
    }

    /// The address a request goes to (the scan's endpoint host).
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn visits(&self) -> Vec<Visit> {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .visits
            .clone()
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(accept) = self.accept.take() {
            // The held port, if the peer died, goes with the peer.
            drop(accept.join());
        }
    }
}

/// Percent escapes and `+` decoded; a bad escape stays as it is.
fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let hex = s
            .get(i + 1..i + 3)
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (b[i], hex) {
            (b'+', _) => out.push(b' '),
            (b'%', Some(byte)) => {
                out.push(byte);
                i += 2;
            }
            (c, _) => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn q_of(target: &str) -> String {
    let query = target.split_once('?').map_or("", |(_, query)| query);
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix("q="))
        .map_or_else(String::new, decode)
}

fn sleep_of(q: &str) -> Duration {
    let upper = q.to_ascii_uppercase();
    upper
        .find("SLEEP(")
        .and_then(|at| {
            let rest = &upper[at + 6..];
            rest.split(')').next()?.trim().parse::<f64>().ok()
        })
        .filter(|s| s.is_finite() && *s > 0.0)
        .map_or(Duration::ZERO, |s| Duration::from_secs_f64(s.min(10.0)))
}

/// bn-8ejx: a seeded lateness for each answer of a peer.
#[derive(Clone, Copy)]
struct Jitter {
    seed: u64,
    max_ms: u64,
}

impl Jitter {
    /// The lateness of arrival `n`: splitmix64 of the seed and `n`.
    const fn late(self, n: usize) -> Duration {
        let mut z = self.seed.wrapping_add(
            (n as u64)
                .wrapping_add(1)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15),
        );
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        Duration::from_millis(z % (self.max_ms + 1))
    }
}

/// The peer is done with connection `conn`: it is over, and its watch
/// handle goes before the thread's own stream, so the close is real.
struct Finished<'a>(&'a Mutex<Log>, usize);

impl Drop for Finished<'_> {
    fn drop(&mut self) {
        let mut log = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        log.conns[self.1].over = true;
        log.conns[self.1].watch = None;
    }
}

fn serve(
    stream: TcpStream,
    log: &Mutex<Log>,
    (conn, during): (usize, Vec<usize>),
    delay: Duration,
    rule: &Rule,
    scale: f64,
    jitter: Option<Jitter>,
) {
    let _finished = Finished(log, conn);
    let mut stream = bounded_within(stream, GUARD);
    let mut head = Vec::new();
    let mut buf = [0_u8; 4096];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
        if head.len() > 64 * 1024 {
            return;
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let target = text.split(' ').nth(1).unwrap_or_default().to_owned();
    let q = q_of(&target);
    let reply = rule(&target, &text);
    let at = {
        let mut log = log.lock().unwrap_or_else(PoisonError::into_inner);
        let n = log.visits.len();
        log.visits.push(Visit {
            n,
            q: q.clone(),
            conn,
            during,
            start: Instant::now(),
            answered: None,
            challenged: reply == Reply::Challenge,
        });
        n
    };
    let answered = || {
        log.lock().unwrap_or_else(PoisonError::into_inner).visits[at].answered =
            Some(Instant::now());
    };
    // The answer begins: the client goes on only after it, so the request
    // is no longer in flight for a connection accepted later.
    let over = || {
        log.lock().unwrap_or_else(PoisonError::into_inner).conns[conn].over = true;
    };
    if q.starts_with("!hang") {
        // Until the client gives up (in flight until then).
        while matches!(stream.read(&mut buf), Ok(n) if n > 0) {}
        answered();
        return;
    }
    if q.starts_with("!drip") {
        // Answered at once, and in flight until the client closes it.
        answered();
        let _ = stream.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        let guard = Instant::now() + GUARD;
        while Instant::now() < guard {
            std::thread::sleep(Duration::from_millis(100));
            if stream.write_all(b"1\r\na\r\n").is_err() {
                break;
            }
        }
        return;
    }
    if q.starts_with("!cut") || reply == Reply::Cut {
        answered();
        over();
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc");
        return;
    }
    let late = jitter.map_or(Duration::ZERO, |j| j.late(at));
    std::thread::sleep(delay.max(sleep_of(&q).mul_f64(scale)) + late);
    answered();
    over();
    if reply == Reply::Challenge {
        // The bot-protection shape the scan's matcher classes as blocked
        // (the testbed's own challenge page, bn-nrr8).
        let body = b"<!doctype html><html><head><title>Just a moment...</title></head>\
<body><p>Checking your browser.</p></body></html>";
        let _ = write!(
            stream,
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\n\
cf-mitigated: challenge\r\nCache-Control: no-store\r\nContent-Length: {}\r\n\
Connection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(body);
        return;
    }
    if let Reply::Forbidden(page) = reply {
        let _ = write!(
            stream,
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
Connection: close\r\n\r\n{page}",
            page.len()
        );
        return;
    }
    let body = b"{\"results\":0}";
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(body);
}

/// Whether `a` and `b` were in flight at the peer at once: one of them was
/// accepted while the other was (bn-3h1n: read in accept order from the
/// kernel's view of each connection, not from a peer thread's stamps).
pub fn overlapped(a: &Visit, b: &Visit) -> bool {
    if a.conn == b.conn {
        return false;
    }
    a.during.contains(&b.conn) || b.during.contains(&a.conn)
}

/// No visit that `timed` picks overlaps any other visit, at the peer: none
/// was accepted while a timed one was in flight (not answered and not
/// closed by the client), and no timed one while another was.
pub fn assert_alone(visits: &[Visit], timed: impl Fn(&Visit) -> bool) {
    for t in visits.iter().filter(|v| timed(v)) {
        for o in visits {
            assert!(
                !overlapped(t, o),
                "visit {} ({:?}) overlapped timed visit {} ({:?})",
                o.n,
                o.q,
                t.n,
                t.q
            );
        }
    }
}

/// Every other visit after the timed ones arrived before the lane could
/// have run out on its own: the lane was let go, not expired. The lane
/// was granted once the host drained, so no earlier than the answer of the
/// last other visit that began before the first timed one; on its own it
/// would have lasted `hold` (what the measurement asked for) from there.
fn assert_released(visits: &[Visit], timed: impl Fn(&Visit) -> bool, hold: Duration) {
    let first = visits
        .iter()
        .filter(|v| timed(v))
        .map(|v| v.start)
        .min()
        .expect("a timed visit");
    let last = visits
        .iter()
        .filter(|v| timed(v))
        .map(|v| v.answered.unwrap_or(v.start))
        .max()
        .expect("a timed visit");
    let Some(granted) = visits
        .iter()
        .filter(|v| !timed(v) && v.start < first)
        .filter_map(|v| v.answered)
        .max()
    else {
        return;
    };
    let after: Vec<&Visit> = visits
        .iter()
        .filter(|v| !timed(v) && v.start > last)
        .collect();
    for v in after {
        assert!(
            v.start < granted + hold,
            "a request waited for the lane's end, not its release"
        );
    }
}

// ---- A real engine -----------------------------------------------------------------

struct Lab {
    _tmp: tempfile::TempDir,
    project: PathBuf,
    testbed: Testbed,
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
}

/// One run as a test asks for it.
#[derive(Clone)]
struct Ask {
    flow: FlowId,
    check: &'static str,
    point: (Location, &'static str),
    options: points::Options,
}

impl Ask {
    fn new(flow: FlowId, check: &'static str, point: (Location, &'static str)) -> Self {
        Self {
            flow,
            check,
            point,
            options: points::Options::default(),
        }
    }

    fn q(flow: FlowId, check: &'static str) -> Self {
        Self::new(flow, check, (Location::Query, "q"))
    }
}

/// One scan job's runs as they came back.
struct JobRun {
    /// `None`: the run was cancelled by the test.
    outcomes: Vec<Option<ActiveOutcome>>,
    counters: JobCounters,
}

impl Lab {
    fn start(scripts: &[(&str, &str)]) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        std::fs::create_dir_all(root.join("run")).expect("run dir");
        let dir = root.join("config/teapot/scripts");
        std::fs::create_dir_all(&dir).expect("scripts dir");
        for (name, text) in scripts {
            std::fs::write(dir.join(format!("{name}.lua")), text).expect("script");
        }
        std::fs::write(
            project.join(".teapot/config.toml"),
            format!(
                "[proxy]\nport = 0\nworkers = 2\nupstream-response-timeout-secs = {}\n\n[jobs]\nrate = 200\nconcurrency = 8\n",
                CAP.as_secs()
            ),
        )
        .expect("config");
        let env = Env::new()
            .with("XDG_RUNTIME_DIR", root.join("run"))
            .with("XDG_DATA_HOME", root.join("data"))
            .with("XDG_STATE_HOME", root.join("state"))
            .with("XDG_CONFIG_HOME", root.join("config"));
        let mut opts = EngineOptions::new(ProjectDir::new(&project), env);
        opts.handle_signals = false;
        opts.log = None;
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            engine::run(opts, |started| {
                tx.send(started.clone()).expect("send started");
            })
        });
        let started = rx.recv_timeout(GUARD).expect("the engine started");
        let testbed = Testbed::start().expect("testbed");
        let lab = Self {
            _tmp: tmp,
            project,
            testbed,
            started,
            thread,
        };
        lab.ok("scope.add", &json!({"target": "127.0.0.1"}));
        lab
    }

    fn ok(&self, command: &str, args: &Value) -> Value {
        let mut conn = Connection::connect(
            &self.started.control_socket,
            &Hello::new(ClientKind::Cli, None),
            &ClientConfig::default(),
        )
        .expect("control socket");
        conn.call(
            command,
            args,
            Confirmation::Yes,
            &mut CollectItems::default(),
        )
        .unwrap_or_else(|e| panic!("{command}: {e:?}"))
        .value
    }

    fn requests(&self) -> u64 {
        self.testbed.recorder().request_count()
    }

    /// One GET through the proxy to `origin`; the stored flow's id once it
    /// can be read.
    ///
    /// bn-3129: the flow is this GET's own, newer than every proxy flow
    /// stored before it. The proxy answers before the store has the flow,
    /// so the newest flow of `path` when the answer is read may still be
    /// one an earlier GET made, to an earlier peer on another port: a scan
    /// of it went to that peer, long gone, and was refused
    /// (`connect-failed`, a `screen-refused` screen).
    fn base(&self, origin: SocketAddr, path: &str) -> FlowId {
        let after = self.query("SELECT coalesce(max(id), 0) FROM flows WHERE origin = 'proxy'");
        let mut stream = bounded_within(
            TcpStream::connect(self.started.listener).expect("connect"),
            GUARD,
        );
        write!(
            stream,
            "GET http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        assert!(reply.starts_with(b"HTTP/1.1 "), "a response");
        let deadline = Instant::now() + GUARD;
        let sql = format!(
            "SELECT coalesce(max(m.flow_id), 0) FROM messages m JOIN flows f ON f.id = m.flow_id \
             WHERE m.target LIKE '%{}' AND f.origin = 'proxy' AND f.id > {after}",
            path.replace('\'', "''")
        );
        loop {
            let id = self.query(&sql);
            let flow = FlowId(u64::try_from(id).expect("an id"));
            if id > 0
                && matches!(
                    flows::get(&*self.started.engine, flow),
                    Ok(OpValue::Flow(f)) if f.flow.response.is_some()
                )
            {
                return flow;
            }
            assert!(Instant::now() < deadline, "the base flow was never stored");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn query(&self, sql: &str) -> i64 {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        conn.query_row(sql, [], |r| r.get::<_, i64>(0)).expect(sql)
    }

    /// Starts one scan job running every ask at once. The job's id comes
    /// first; then the runs. `cancel_after`: each run is dropped (as a
    /// cancelled scan drops it) that long after it began.
    fn spawn(
        &self,
        asks: Vec<Ask>,
        cancel_after: Option<Duration>,
    ) -> (mpsc::Receiver<u64>, mpsc::Receiver<Result<JobRun, String>>) {
        let engine = Arc::clone(&self.started.engine);
        let (id_tx, id_rx) = mpsc::channel();
        let (tx, rx) = mpsc::channel();
        self.started
            .engine
            .tasks
            .0
            .try_spawn_with_cx(move |cx| async move {
                let result = async {
                    let registry = engine.checks.registry(&engine.lua.scripts());
                    let handle = engine
                        .jobs
                        .start(&cx, JobSpec::new("scan", json!({})).max_requests(1_000))
                        .await
                        .map_err(|e| format!("job: {e}"))?;
                    let _ = id_tx.send(handle.job_ref().id().0);
                    let mut runs = Vec::new();
                    for ask in asks {
                        let Ok(OpValue::Flow(snapshot)) = flows::get(&*engine, ask.flow) else {
                            return Err(format!("flow {} not readable", ask.flow.0));
                        };
                        let target = ActiveTarget::from_snapshot(Arc::new(*snapshot), &ask.options)
                            .map_err(|e| e.to_string())?;
                        let (location, name) = ask.point;
                        let point = target
                            .points
                            .iter()
                            .find(|p| p.location == location && p.name == name)
                            .cloned()
                            .ok_or_else(|| format!("no point {name}"))?;
                        let entry = registry
                            .get(ask.check)
                            .ok_or_else(|| format!("no check {}", ask.check))?;
                        runs.push(ActiveRun {
                            job: handle.job_ref(),
                            session: None,
                            script: entry.origin.script().unwrap_or_default().to_owned(),
                            check: entry.check.clone(),
                            profile: Profile::Standard,
                            target: Arc::new(target),
                            point: Some(point),
                            baseline: None,
                            probe: None,
                            on_finding: None,
                            readback: None,
                        });
                    }
                    let futures = runs.into_iter().map(|run| {
                        let engine = Arc::clone(&engine);
                        let cx = cx.clone();
                        async move {
                            let running = run_active(&cx, &engine, run);
                            match cancel_after {
                                None => Some(running.await),
                                Some(after) => {
                                    asupersync::time::timeout(cx.now(), after, Box::pin(running))
                                        .await
                                        .ok()
                                }
                            }
                        }
                    });
                    let outcomes = join_all(futures.collect()).await;
                    let counters = handle.job_ref().counters();
                    let _ = handle.finish(json!({}));
                    Ok(JobRun { outcomes, counters })
                }
                .await;
                let _ = tx.send(result);
            })
            .expect("spawn");
        (id_rx, rx)
    }

    fn run(&self, asks: Vec<Ask>) -> JobRun {
        let (_, rx) = self.spawn(asks, None);
        wait(&rx)
    }

    fn stop(self) {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
    }
}

fn wait(rx: &mpsc::Receiver<Result<JobRun, String>>) -> JobRun {
    rx.recv_timeout(GUARD)
        .expect("the runs returned")
        .unwrap_or_else(|e| panic!("{e}"))
}

/// Polls every future to the end, together.
async fn join_all<F: std::future::Future>(futures: Vec<F>) -> Vec<F::Output> {
    let mut slots: Vec<Option<std::pin::Pin<Box<F>>>> =
        futures.into_iter().map(|f| Some(Box::pin(f))).collect();
    let mut out: Vec<Option<F::Output>> = slots.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (slot, done) in slots.iter_mut().zip(out.iter_mut()) {
            if let Some(f) = slot {
                match f.as_mut().poll(cx) {
                    std::task::Poll::Ready(v) => {
                        *done = Some(v);
                        *slot = None;
                    }
                    std::task::Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    out.into_iter().map(|v| v.expect("ready")).collect()
}

/// bn-2wsm: the run's verdict is not a screen's (`screen-fast`, `screen-...`):
/// its screen was slow, and the measurement went on.
fn went_past_the_screen(out: &Value) -> bool {
    out["reason"]
        .as_str()
        .is_none_or(|r| !r.starts_with("screen-"))
}

fn value(outcome: Option<&ActiveOutcome>) -> &Value {
    outcome
        .expect("the run was not cancelled")
        .result
        .as_ref()
        .unwrap_or_else(|e| panic!("the run failed: {e}"))
}

/// The delays every lab timing check asks for.
const DELAYS: [Duration; 2] = [Duration::from_millis(500), Duration::from_millis(1_000)];

const CHECKS: &str = r#"local t = require("teapot")
local function result(r)
  return { confirmed = r.confirmed, verdict = r.verdict, reason = r.reason, message = r.message,
           confidence = r.confidence, sent = r.detail.sent, tolerance = r.detail.tolerance_ms,
           rounds = r.detail.rounds and #r.detail.rounds or 0, evidence = #r.evidence }
end
t.check.active{
  id = "lab.timing", title = "Time-based", severity = "high", timing = true, payloads = 0,
  run = function(ctx)
    local r = ctx:timing{ control = "x' AND 1=1-- t",
      delays = { { ctx.point:with("x' AND SLEEP(0.5)-- t"), 0.5 }, { "x' AND SLEEP(1)-- t", 1 } } }
    local out = result(r)
    if r.confirmed then
      local rep = ctx:report{ confidence = r.confidence, evidence = r.evidence, detail = { timing = r.detail } }
      out.finding = rep.finding
    end
    local again = ctx:timing{ control = "x", delays = { { "a", 0.5 }, { "b", 1 } } }
    out.again, out.again_reason = again.verdict, again.reason
    return out
  end,
}
t.check.active{
  id = "lab.screened", title = "Screened time-based", severity = "high", timing = true, payloads = 1,
  run = function(ctx)
    return result(ctx:timing{ control = "x", screen = true,
      delays = { { "x SLEEP(0.5)", 0.5 }, { "x SLEEP(1)", 1 } } })
  end,
}
-- bn-2wsm: the same screen with delays far above anything load adds: its
-- threshold is 2.5 s, past the proxy's 2 s response timeout, so an answer
-- that is not a timeout is always under it. For a test of what a fast
-- screen does, never of how fast this machine is.
t.check.active{
  id = "lab.screened-far", title = "Screened time-based, far delays", severity = "high", timing = true, payloads = 1,
  run = function(ctx)
    return result(ctx:timing{ control = "x", screen = true,
      delays = { { "x SLEEP(5)", 5 }, { "x SLEEP(10)", 10 } } })
  end,
}
t.check.active{
  id = "lab.hostile", title = "Hostile peer", severity = "high", timing = true,
  run = function(ctx)
    local mode = "!" .. ctx.point.value
    -- bn-2wsm: far delays (5 s and 10 s: no probe waits past the 2 s the
    -- proxy allows, so none is ever slept): a slow control under load
    -- cannot end the measurement as `spread-too-wide` before the hostile
    -- delay probe is sent.
    return result(ctx:timing{ control = "ok", delays = { { mode, 5 }, { mode .. "2", 10 } } })
  end,
}
t.check.active{
  id = "lab.host", title = "A delay rewrites the Host", severity = "high", timing = true,
  run = function(ctx)
    -- bn-2wsm: far delays, as `lab.hostile`: the refused delay is never
    -- sent, and a spread of the controls cannot rule it out first.
    return result(ctx:timing{ control = ctx.point.value, delays = { { "evil.example", 5 }, { ctx.point.value, 10 } } })
  end,
}
t.check.active{
  id = "lab.undeclared", title = "No timing declared", severity = "high",
  run = function(ctx)
    return result(ctx:timing{ control = "x", delays = { { "a", 0.5 }, { "b", 1 } } })
  end,
}
t.check.active{
  id = "lab.busy", title = "Busy", severity = "info", payloads = 4,
  run = function(ctx)
    for i = 1, 4 do ctx:send(ctx.point:with("busy SLEEP(0.1) " .. i)) end
    return { done = true }
  end,
}
t.check.active{
  id = "lab.after", title = "After", severity = "info", payloads = 1,
  run = function(ctx)
    return { class = ctx:send(ctx.point:with("after")).class }
  end,
}
"#;

fn is_timed(v: &Visit) -> bool {
    !v.q.starts_with("busy") && v.q != "after" && v.q != "1"
}

// ---- The sleeper confirms, the jitter does not; units and the estimate ---------------

#[test]
fn the_testbed_sleeper_confirms_alone_the_jitter_does_not_and_every_probe_is_a_counted_unit() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let origin = lab.testbed.http_addr();
    let sleeper = lab.base(origin, "/app/race/sleep?q=1");
    let jitter = lab.base(origin, "/app/race/jitter?q=1");
    let before = lab.requests();
    let run = lab.run(vec![Ask::q(sleeper, "lab.timing")]);
    let at_peer = lab.requests() - before;
    let out = value(run.outcomes[0].as_ref());
    assert_eq!(out["verdict"], "confirmed", "{out}");
    assert_eq!(out["confirmed"], true, "{out}");
    assert_eq!(out["confidence"], "firm", "{out}");
    assert_eq!(out["rounds"], 2, "{out}");
    assert_eq!(out["sent"], u64::from(BASE_PROBES), "{out}");
    assert_eq!(out["evidence"], u64::from(BASE_PROBES), "{out}");
    assert!(out["finding"].as_i64().is_some(), "{out}");
    // A second measurement does not fit the run's allowance: refused, and
    // nothing more reaches the peer.
    assert_eq!(out["again"], "refused", "{out}");
    assert_eq!(out["again_reason"], "payload-ceiling", "{out}");
    // Every probe reached the peer once and is a unit of the job.
    assert_eq!(at_peer, u64::from(BASE_PROBES), "never retried");
    assert_eq!(run.counters.sent, at_peer);
    assert_eq!(run.counters.units, at_peer);
    assert_eq!(run.outcomes[0].as_ref().map(|o| o.sent), Some(BASE_PROBES));

    let before = lab.requests();
    let run = lab.run(vec![Ask::q(jitter, "lab.timing")]);
    let out = value(run.outcomes[0].as_ref());
    assert_ne!(out["verdict"], "confirmed", "{out}");
    assert!(out["finding"].is_null(), "{out}");
    // Both of the run's measurements (the second fits what the first left
    // of the allowance): every probe at the peer once, each a unit.
    let sent = u64::from(run.outcomes[0].as_ref().map_or(0, |o| o.sent));
    assert!(sent <= u64::from(PROBES), "{sent}");
    assert_eq!(lab.requests() - before, sent);
    assert_eq!(run.counters.units, sent);

    // The estimate counts one measurement for every work item of a check
    // that declares `timing = true`, and none for one that does not.
    let registry = lab
        .started
        .engine
        .checks
        .registry(&lab.started.engine.lua.scripts());
    let timed = registry
        .get("lab.timing")
        .and_then(|e| e.check.spec())
        .expect("spec");
    let untimed = registry
        .get("lab.busy")
        .and_then(|e| e.check.spec())
        .expect("spec");
    assert_eq!(timed.timing, PROBES);
    let Ok(OpValue::Flow(snapshot)) = flows::get(&*lab.started.engine, sleeper) else {
        panic!("the base flow");
    };
    let request = &snapshot.flow.request;
    let dest = snapshot.flow.destination.clone().expect("destination");
    let flow = FlowInput {
        meta: FlowMeta {
            id: sleeper.0,
            shape: Shape::of(&Input::from_request(&dest, request, &[]).expect("shape")),
            answered: true,
            in_scope: true,
            session: None,
            name_restricted: false,
            error_answer: false,
            send_dir: None,
            send_context: None,
        },
        extraction: extract(&Parts::of(request, b""), &points::Options::default()),
    };
    let plan = ScanPlan::build(&[flow], &[timed, untimed], &PlanOptions::default());
    let items = plan.work().filter(|w| w.check.id == "lab.timing").count();
    assert!(items > 0);
    assert_eq!(
        plan.estimate.stages.timing.at_most,
        u64::from(PROBES) * u64::try_from(items).expect("count"),
        "one measurement per work item of the timing check, none for the other"
    );
    assert!(plan.estimate.requests.at_most >= plan.estimate.stages.timing.at_most);
    lab.stop();
}

// ---- Eight concurrent scan requests: the confirmation is alone at the peer -----------

#[test]
fn with_eight_concurrent_scan_requests_a_confirmation_sees_one_request_at_a_time_at_the_peer() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let peer = Peer::start();
    let flow = lab.base(peer.addr, "/peer?q=1");
    let mut asks: Vec<Ask> = (0..8).map(|_| Ask::q(flow, "lab.busy")).collect();
    asks.insert(2, Ask::q(flow, "lab.timing"));
    let run = lab.run(asks);
    // bn-2wsm: what this test is about is where the probes fall at the
    // peer, not what a loaded machine's answer times make of them: a
    // measurement that ran (any verdict but a refusal, with every probe it
    // sent at the peer once), never a confirmation.
    let out = value(run.outcomes[2].as_ref());
    assert_ne!(out["verdict"], "refused", "{out}");
    let visits = peer.visits();
    let timed: Vec<&Visit> = visits.iter().filter(|v| is_timed(v)).collect();
    assert!(!timed.is_empty(), "{out}");
    assert_eq!(
        timed.len(),
        run.outcomes[2].as_ref().map_or(0, |o| o.sent) as usize,
        "{timed:?}"
    );
    // The busy requests really were concurrent: some overlapped others.
    let busy: Vec<&Visit> = visits.iter().filter(|v| v.q.starts_with("busy")).collect();
    assert_eq!(busy.len(), 32);
    let overlapping = busy.iter().any(|a| busy.iter().any(|b| overlapped(a, b)));
    assert!(overlapping, "the scan's own requests ran at once");
    // Each timing probe was alone at the peer, and the lane let the host
    // go when the measurement ended.
    assert_alone(&visits, is_timed);
    assert_released(&visits, is_timed, hold_for(DELAYS, CAP));
    drop(peer);
    lab.stop();
}

// ---- bn-36jp: the screen runs on the lane ---------------------------------------------

/// A slow screen goes on into the measurement without letting the lane go:
/// with eight busy runs at the host, the screen and every probe after it are
/// alone at the peer and no other request comes between them.
#[test]
fn a_slow_screen_goes_on_into_the_measurement_on_the_same_held_lane() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let peer = Peer::start();
    let flow = lab.base(peer.addr, "/peer?q=1");
    let mut asks: Vec<Ask> = (0..8).map(|_| Ask::q(flow, "lab.busy")).collect();
    asks.insert(2, Ask::q(flow, "lab.screened"));
    let run = lab.run(asks);
    // bn-2wsm: the peer holds the screen's 500 ms (an answer is never
    // early), so the screen is slow and the measurement goes on, whatever
    // the machine's load makes of the measurement's own verdict.
    let out = value(run.outcomes[2].as_ref());
    assert_ne!(out["verdict"], "refused", "{out}");
    assert!(went_past_the_screen(out), "{out}");
    // The screen is a payload send, the measurement's probes timing ones:
    // the screen and at least one probe, every one of them at the peer once.
    let sent = run.outcomes[2].as_ref().map_or(0, |o| o.sent);
    assert!(sent > 1, "{out}");
    let visits = peer.visits();
    let timed: Vec<&Visit> = visits.iter().filter(|v| is_timed(v)).collect();
    assert_eq!(timed.len(), sent as usize, "{timed:?}");
    assert_alone(&visits, is_timed);
    // Held from the screen to the last probe: nothing else began between.
    let first = timed.iter().map(|v| v.start).min().expect("a timed visit");
    let last = timed
        .iter()
        .map(|v| v.answered.unwrap_or(v.start))
        .max()
        .expect("a timed visit");
    for v in visits.iter().filter(|v| !is_timed(v)) {
        assert!(
            v.start < first || v.start > last,
            "visit {} ({:?}) began while the lane was held",
            v.n,
            v.q
        );
    }
    drop(peer);
    lab.stop();
}

/// A fast screen lets the lane go at once: one request at the peer, a
/// payload unit, verdict `not-suspected`, nothing measured.
#[test]
fn a_fast_screen_sends_one_request_and_lets_the_lane_go() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    // bn-2wsm: a peer that holds nothing, but is 400 ms late with every
    // answer, as a loaded machine makes it (past the 250 ms threshold of
    // `lab.screened`, which flaked), and a screen whose threshold is far
    // past that (`lab.screened-far`): the verdict has one reading.
    let peer = Peer::start_scaled_holding(0.0, Duration::from_millis(400));
    let flow = lab.base(peer.addr, "/peer?q=1");
    let mark = peer.visits().len();
    let run = lab.run(vec![Ask::q(flow, "lab.screened-far")]);
    let out = value(run.outcomes[0].as_ref());
    assert_eq!(out["verdict"], "not-suspected", "{out}");
    assert_eq!(out["reason"], "screen-fast", "{out}");
    assert_eq!(out["confirmed"], false, "{out}");
    let visits = &peer.visits()[mark..];
    assert_eq!(visits.len(), 1, "{visits:?}");
    assert_eq!(visits[0].q, "x SLEEP(5)");
    assert_eq!(run.counters.units, 1);
    assert_eq!(run.outcomes[0].as_ref().map(|o| o.sent), Some(1));
    drop(peer);
    lab.stop();
}

// ---- Hostile peers end at the wait, and the host is let go ----------------------------

#[test]
fn a_peer_that_never_answers_drips_for_ever_or_cuts_the_answer_ends_the_measurement_and_lets_the_host_go()
 {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let peer = Peer::start();
    let after = lab.base(peer.addr, "/peer?q=1");
    for mode in ["hang", "drip", "cut"] {
        let flow = lab.base(peer.addr, &format!("/peer?q={mode}"));
        let mark = peer.visits().len();
        let (timing, other) = with_other(
            &lab,
            &peer,
            Ask::q(flow, "lab.hostile"),
            after,
            None,
            |_| {},
        );
        let out = value(timing.outcomes[0].as_ref());
        assert_eq!(out["verdict"], "inconclusive", "{mode}: {out}");
        assert_eq!(out["reason"], "no-answer", "{mode}: {out}");
        assert_eq!(value(other.outcomes[0].as_ref())["class"], "answered");
        // The hostile probe was sent once (never retried), and counted.
        let visits = peer.visits();
        let hostile = visits
            .iter()
            .filter(|v| v.n >= mark && v.q.starts_with('!'))
            .count();
        assert_eq!(hostile, 1, "{mode}: {visits:?}");
        assert_eq!(
            timing.counters.units,
            out["sent"].as_u64().expect("sent"),
            "{mode}"
        );
        assert_scenario(&peer, mark, |v| v.q == "ok" || v.q.starts_with('!'));
        // bn-tte3: the hostile probe's flow ended in band, before any
        // restart could recover it: `interrupted` with an unknown outcome,
        // never left `live`. The dripping peer never goes quiet, so only
        // the probe's own cut ends it: tagged `deadline`.
        let probes = hostile_flows(&lab, mode);
        assert_eq!(probes.len(), 1, "{mode}: {probes:?}");
        let (state, tags, error) = &probes[0];
        assert_eq!(state, "interrupted", "{mode}: {probes:?}");
        assert!(tags.contains("outcome-unknown"), "{mode}: {probes:?}");
        assert_eq!(
            tags.contains("deadline"),
            mode == "drip",
            "{mode}: {probes:?}"
        );
        if mode == "drip" {
            assert!(
                error.contains("the timing probe was cut"),
                "{mode}: {error}"
            );
        }
    }
    drop(peer);
    lab.stop();
}

/// bn-tte3: the stored flows of the `lab.hostile` probes in `mode`: the
/// state, the tags (space-separated) and the error of each.
fn hostile_flows(lab: &Lab, mode: &str) -> Vec<(String, String, String)> {
    let conn = open_read(&ProjectDir::new(&lab.project)).expect("reader");
    let sql = format!(
        "SELECT f.state, \
           (SELECT coalesce(group_concat(t.tag, ' '), '') FROM flow_tags t WHERE t.flow_id = f.id), \
           coalesce(f.error, '') \
         FROM flows f \
         WHERE f.origin = 'scan' AND f.query LIKE '%{mode}%' \
           AND EXISTS (SELECT 1 FROM flow_tags t WHERE t.flow_id = f.id AND t.tag = 'check:lab.hostile') \
         ORDER BY f.id"
    );
    let mut stmt = conn.prepare(&sql).expect("prepare");
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .expect("query")
        .map(|row| row.expect("row"))
        .collect()
}

/// Runs `ask` in one scan job and, once its first probe reached the peer,
/// another job's `lab.after` to the same host (held by the lane); `between`
/// gets the first job's id then. Both jobs' runs.
fn with_other(
    lab: &Lab,
    peer: &Peer,
    ask: Ask,
    after: FlowId,
    cancel_after: Option<Duration>,
    between: impl FnOnce(u64),
) -> (JobRun, JobRun) {
    let mark = peer.visits().len();
    let (id, timing) = lab.spawn(vec![ask], cancel_after);
    let id = id.recv_timeout(GUARD).expect("job id");
    let deadline = Instant::now() + GUARD;
    while !peer.visits().iter().any(|v| v.n >= mark && v.q == "ok") {
        assert!(Instant::now() < deadline, "the measurement never began");
        std::thread::sleep(Duration::from_millis(5));
    }
    let (_, other) = lab.spawn(vec![Ask::q(after, "lab.after")], None);
    between(id);
    (wait(&timing), wait(&other))
}

/// A scenario's timing probes were alone at the peer, and the request
/// after them went once the lane was let go (not when it ran out).
fn assert_scenario(peer: &Peer, mark: usize, timed: impl Fn(&Visit) -> bool) {
    let visits = peer.visits();
    let timed = |v: &Visit| v.n >= mark && timed(v);
    assert!(visits.iter().any(&timed), "the scenario sent probes");
    // In accept order (bn-3h1n), not by the peer threads' stamps.
    let last = visits.iter().filter(|v| timed(v)).map(|v| v.conn).max();
    let after = visits
        .iter()
        .filter(|v| v.n >= mark && v.q == "after")
        .map(|v| v.conn)
        .max();
    assert!(after > last, "the other request went after: {visits:?}");
    assert_alone(&visits, timed);
    assert_released(&visits, timed, hold_for(DELAYS, CAP));
}

// ---- Every other way out lets the host go ---------------------------------------------

#[test]
fn a_stop_a_cancelled_scan_and_a_refusal_each_let_the_host_go() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let peer = Peer::start();
    let hang = lab.base(peer.addr, "/peer?q=hang");
    let after = lab.base(peer.addr, "/peer?q=1");
    let probe = |v: &Visit| v.q == "ok" || v.q.starts_with('!');

    // `jobs stop` mid-measurement: the run raises the job's end.
    let mark = peer.visits().len();
    let engine = Arc::clone(&lab.started.engine);
    let (stopped, other) = with_other(
        &lab,
        &peer,
        Ask::q(hang, "lab.hostile"),
        after,
        None,
        move |id| {
            let _ = engine.jobs.stop_job(StopJobId(id), "jobs stop");
        },
    );
    // The run ends in the stop. Where the stop meets the run decides its
    // words (bn-3h1n): the Lua job's own stop path (`stopped`, kind
    // Stopped), or an op that found the job ended (a send in flight, the
    // lane's next probe, the job's own check before it: the job's end,
    // state Stopped). So the kind and the state are read, not the message.
    let stopped = stopped.outcomes[0].as_ref().expect("not cancelled");
    let Err(JobError::Script(error)) = &stopped.result else {
        panic!("the stop raised nothing: {:?}", stopped.result);
    };
    let ended = stopped.ended.as_ref().map(|e| e.state);
    assert!(
        error.kind == ErrorKind::Stopped || ended == Some(JobState::Stopped),
        "{error:?}; the job's end: {:?}",
        stopped.ended
    );
    assert_eq!(value(other.outcomes[0].as_ref())["class"], "answered");
    assert_scenario(&peer, mark, probe);

    // A scan cancelled mid-measurement drops its run, and the lane with it.
    let mark = peer.visits().len();
    let (cancelled, other) = with_other(
        &lab,
        &peer,
        Ask::q(hang, "lab.hostile"),
        after,
        Some(Duration::from_millis(1_500)),
        |_| {},
    );
    assert!(cancelled.outcomes[0].is_none(), "cancelled");
    assert_eq!(value(other.outcomes[0].as_ref())["class"], "answered");
    assert_scenario(&peer, mark, probe);

    // A delay the gate refuses mid-measurement ends it as data.
    let host = lab.base(peer.addr, "/peer?q=ok");
    let mut ask = Ask::new(host, "lab.host", (Location::Header, "host"));
    ask.options = points::Options {
        headers: vec!["Host".to_owned()],
        session_cookies: Vec::new(),
    };
    let mark = peer.visits().len();
    let (run, other) = with_other(&lab, &peer, ask, after, None, |_| {});
    let out = value(run.outcomes[0].as_ref());
    assert_eq!(out["verdict"], "refused", "{out}");
    assert_eq!(out["reason"], "host-disagrees", "{out}");
    assert_eq!(value(other.outcomes[0].as_ref())["class"], "answered");
    assert_scenario(&peer, mark, probe);

    // Undeclared: refused before any lane, nothing sent.
    let before = peer.visits().len();
    let run = lab.run(vec![Ask::q(after, "lab.undeclared")]);
    let out = value(run.outcomes[0].as_ref());
    assert_eq!(
        (&out["verdict"], &out["reason"]),
        (&json!("refused"), &json!("timing-not-declared")),
        "{out}"
    );
    assert_eq!(peer.visits().len(), before);
    assert_eq!(run.counters.units, 0);
    drop(peer);
    lab.stop();
}

// ---- bn-3129: one engine, many scan jobs ---------------------------------------------

/// One engine, a fresh peer for each of six scan jobs in turn: every job's
/// screen goes to its own peer (one request there, `screen-fast`), and a
/// measurement after it sends its probes there and does not confirm.
#[test]
fn every_scan_job_of_one_engine_sends_its_screen_to_its_own_peer() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    for n in 0..6 {
        let peer = Peer::start_scaled(0.0);
        let flow = lab.base(peer.addr, "/peer?q=1");
        let mark = peer.visits().len();
        let run = lab.run(vec![Ask::q(flow, "lab.screened-far")]);
        let out = value(run.outcomes[0].as_ref());
        assert_eq!(out["reason"], "screen-fast", "peer {n}: {out}");
        assert_eq!(peer.visits()[mark..].len(), 1, "peer {n}: one screen");
        let mark = peer.visits().len();
        let run = lab.run(vec![Ask::q(flow, "lab.timing")]);
        let out = value(run.outcomes[0].as_ref());
        assert_ne!(out["verdict"], "confirmed", "peer {n}: {out}");
        assert_ne!(out["verdict"], "refused", "peer {n}: {out}");
        let sent = run.outcomes[0].as_ref().map_or(0, |o| o.sent);
        assert!(sent > 0, "peer {n}: {out}");
        assert_eq!(peer.visits()[mark..].len(), sent as usize, "peer {n}");
        drop(peer);
    }
    lab.stop();
}

/// A scan job stopped mid-measurement and one cancelled mid-measurement
/// hold nothing after: in the same engine, the next job's screen at that
/// host goes on into a measurement, alone at the peer (not into a refusal
/// or a stale hold), a job at a new host sends its screen, and the limiter
/// has nothing left in flight or waiting.
#[test]
fn a_stopped_or_cancelled_scan_job_holds_nothing_for_the_next_jobs() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let peer = Peer::start();
    let hang = lab.base(peer.addr, "/peer?q=hang");
    let after = lab.base(peer.addr, "/peer?q=1");
    let engine = Arc::clone(&lab.started.engine);
    let (stopped, _) = with_other(
        &lab,
        &peer,
        Ask::q(hang, "lab.hostile"),
        after,
        None,
        move |id| {
            let _ = engine.jobs.stop_job(StopJobId(id), "jobs stop");
        },
    );
    let stopped = stopped.outcomes[0].as_ref().expect("not cancelled");
    assert!(stopped.result.is_err(), "the stop: {:?}", stopped.result);
    let (cancelled, _) = with_other(
        &lab,
        &peer,
        Ask::q(hang, "lab.hostile"),
        after,
        Some(Duration::from_millis(1_500)),
        |_| {},
    );
    assert!(cancelled.outcomes[0].is_none(), "cancelled");

    for n in 0..2 {
        let mark = peer.visits().len();
        let run = lab.run(vec![Ask::q(after, "lab.screened")]);
        let out = value(run.outcomes[0].as_ref());
        // bn-2wsm: the screen is slow (the peer holds its 500 ms, never
        // less) and goes on into a measurement on the lane, alone at the
        // peer, with every probe it sent there once. Whether a loaded
        // machine's answer times then confirm it is not what a job that
        // holds nothing is about.
        assert_ne!(out["verdict"], "refused", "run {n}: {out}");
        assert!(went_past_the_screen(out), "run {n}: {out}");
        let sent = run.outcomes[0].as_ref().map_or(0, |o| o.sent);
        assert!(sent > 1, "run {n}: {out}");
        let visits = &peer.visits()[mark..];
        assert_eq!(visits.len(), sent as usize, "run {n}: {visits:?}");
        assert_alone(visits, is_timed);
    }
    let fresh = Peer::start_scaled(0.0);
    let flow = lab.base(fresh.addr, "/peer?q=1");
    let run = lab.run(vec![Ask::q(flow, "lab.screened-far")]);
    let out = value(run.outcomes[0].as_ref());
    assert_eq!(out["reason"], "screen-fast", "{out}");
    assert_eq!(fresh.visits().len(), 2, "the GET and one screen");

    let lanes = lab.started.engine.jobs.lanes().status();
    assert_eq!((lanes.in_flight, lanes.waiting), (0, 0), "{lanes:?}");
    drop((peer, fresh));
    lab.stop();
}

// ---- bn-8ejx: answers that vary in time ------------------------------------------------

/// A peer that answers each request late by a seeded 0 to 100 ms (more than
/// the least tolerance, under a quarter of the shorter delay): a peer that
/// holds `SLEEP(n)` still goes from the screen through the measurement to a
/// firm confirmation, alone at the peer.
#[test]
fn answers_that_vary_in_time_still_confirm_a_real_delay() {
    for seed in [11_u64, 12] {
        let lab = Lab::start(&[("lab", CHECKS)]);
        let peer = Peer::start_jittered(1.0, seed, 100);
        let flow = lab.base(peer.addr, "/peer?q=1");
        let run = lab.run(vec![Ask::q(flow, "lab.screened")]);
        let out = value(run.outcomes[0].as_ref());
        assert_eq!(out["verdict"], "confirmed", "seed {seed}: {out}");
        assert_eq!(out["confidence"], "firm", "seed {seed}: {out}");
        assert_alone(&peer.visits(), is_timed);
        drop(peer);
        lab.stop();
    }
}

/// The same jitter at a peer that does not hold the delay: the screen is
/// fast (one request, nothing measured) and a measurement does not confirm,
/// whatever the seed: no false positive.
#[test]
fn answers_that_vary_in_time_never_confirm_a_delay_the_peer_does_not_hold() {
    // One lab, a new peer for each seed: the base GET waits for its own
    // flow (bn-3129), so a later seed's screen goes to its own peer.
    let lab = Lab::start(&[("lab", CHECKS)]);
    for seed in [11_u64, 12, 13, 14, 15] {
        let peer = Peer::start_jittered(0.0, seed, 100);
        let flow = lab.base(peer.addr, "/peer?q=1");
        let mark = peer.visits().len();
        let run = lab.run(vec![Ask::q(flow, "lab.screened-far")]);
        let out = value(run.outcomes[0].as_ref());
        assert_eq!(out["verdict"], "not-suspected", "seed {seed}: {out}");
        assert_eq!(out["reason"], "screen-fast", "seed {seed}: {out}");
        assert_eq!(peer.visits()[mark..].len(), 1, "seed {seed}: one screen");
        let mark = peer.visits().len();
        let run = lab.run(vec![Ask::q(flow, "lab.timing")]);
        let out = value(run.outcomes[0].as_ref());
        assert_ne!(out["verdict"], "confirmed", "seed {seed}: {out}");
        assert!(out["finding"].is_null(), "seed {seed}: {out}");
        assert!(peer.visits()[mark..].len() <= PROBES as usize);
        drop(peer);
    }
    lab.stop();
}

// ---- bn-2wsm: a peer that died keeps its port ------------------------------------------

/// A peer that dies (`start_dying`) stops answering and refuses every later
/// connect, and its port is held, not freed: nothing else can bind it while
/// the peer lives (a dropped listener gave the port back to the next process
/// that bound one, which then answered the "refused" connect).
///
/// The test waits for the peer's death (the listener closed) before it
/// connects again (bn-2nws8). A connect made while the listener closes can
/// be reset, not refused: its handshake finished in the backlog, and the
/// close resets what is queued. After the close there is no backlog, so
/// the kernel answers every connect with a refusal, and only a refusal.
#[test]
fn a_dead_peers_port_refuses_and_nothing_else_can_take_it() {
    let mut peer = Peer::start_dying(1);
    let addr = peer.addr();
    drop(TcpStream::connect(addr).expect("the one connection it accepts"));
    peer.wait_dead();
    for _ in 0..50 {
        let taken = TcpListener::bind(addr).expect_err("the dead peer's port is held");
        assert_eq!(taken.kind(), std::io::ErrorKind::AddrInUse, "{taken}");
        let err = TcpStream::connect(addr).expect_err("still refused");
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused, "{err}");
    }
}
