//! Fault tests: each fault kind against a scripted exchange with exact byte
//! counts and exact virtual times, every scenario deterministic over 20 seeds;
//! seeded plans; the content-preserving property; and the engine's stand-in
//! handler under a one-byte-at-a-time client and a mid-head reset.

use std::fmt::Debug;

use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::VirtualTcpStream;
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher};
use teapot_engine::engine::NoResolver;
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig, Stopped};
use teapot_engine::upstream::dial::Dial;

use super::*;
use crate::clock::LabClock;
use crate::counting::{Counted, EndStats};
use crate::driver::{Lab, Run, name_task};
use crate::early_hello::EarlyHello;
use crate::peer::{HttpPeer, Peer};
use crate::seed_loop::SeedLoop;
use crate::vnet::{ConnId, ConnSel, End, VirtualNet};

type Wire = Counted<Faulty<VirtualTcpStream>>;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("test address")
}

/// Both ends of one connection, linked, each counted.
fn wire(a: &FaultPlan, b: &FaultPlan) -> (Wire, Wire) {
    let (x, y) = VirtualTcpStream::pair(addr("10.0.0.1:40000"), addr("192.0.2.1:80"));
    let link = Link::new();
    (
        Counted::new(Faulty::linked(x, a, Arc::clone(&link), 0), Arc::default()),
        Counted::new(Faulty::linked(y, b, link, 1), Arc::default()),
    )
}

fn none() -> FaultPlan {
    FaultPlan::new()
}

fn now_ms() -> u64 {
    virtual_now().map_or(u64::MAX, |t| t.as_nanos() / 1_000_000)
}

/// Reads until `total` bytes, end of stream or an error; returns each read's
/// size and virtual time (ms), and how it stopped.
async fn reads<S: AsyncRead + Unpin>(
    s: &mut S,
    total: usize,
) -> (Vec<(usize, u64)>, Result<(), io::ErrorKind>) {
    let mut events = Vec::new();
    let mut got = 0;
    let mut buf = [0_u8; 256];
    while got < total {
        match s.read(&mut buf).await {
            Ok(0) => return (events, Ok(())),
            Ok(n) => {
                got += n;
                events.push((n, now_ms()));
            }
            Err(e) => return (events, Err(e.kind())),
        }
    }
    (events, Ok(()))
}

/// Runs a scenario over 20 seeds, each twice: every run must give the same
/// trace (nothing here draws from the lab seed). Returns that trace.
fn over_seeds<T: Clone + Eq + Debug + Send + 'static>(
    name: &str,
    mut scenario: impl FnMut(u64) -> Run<T>,
) -> T {
    let mut first: Option<T> = None;
    SeedLoop::new(0..20)
        .min_distinct_schedules(1)
        .check(|seed| {
            let run = scenario(seed);
            match &first {
                None => first = Some(run.output.clone()),
                Some(f) => assert_eq!(f, &run.output, "{name}: seed {seed} changed the trace"),
            }
            run
        });
    first.expect("ran at least one seed")
}

const TEN: &[u8] = b"0123456789";

// --- short reads and writes ------------------------------------------------

#[test]
fn short_reads_move_at_most_n_bytes_per_call() {
    let trace = over_seeds("short reads", |seed| {
        Lab::new("short reads").run(seed, |_cx| async move {
            let plan = FaultPlan::new().read(DirPlan::new().split(Split::Every(3)));
            let (mut a, mut b) = wire(&none(), &plan);
            a.write_all(TEN).await.expect("write");
            let (events, end) = reads(&mut b, 10).await;
            (
                events,
                end,
                b.counters().snapshot(),
                a.counters().snapshot(),
            )
        })
    });
    let (events, end, b, a) = trace;
    assert_eq!(events, [(3, 0), (3, 0), (3, 0), (1, 0)]);
    assert_eq!(end, Ok(()));
    assert_eq!((b.bytes_in, b.reads, b.received), (10, 4, TEN.to_vec()));
    assert_eq!((a.bytes_out, a.writes), (10, 1));
}

#[test]
fn short_writes_return_a_count_below_the_buffer() {
    let trace = over_seeds("short writes", |seed| {
        Lab::new("short writes").run(seed, |_cx| async move {
            let plan = FaultPlan::new().write(DirPlan::new().split(Split::Every(4)));
            let (mut a, mut b) = wire(&plan, &none());
            let mut sizes = Vec::new();
            let mut rest = TEN;
            while !rest.is_empty() {
                let n = a.write(rest).await.expect("write");
                sizes.push(n);
                rest = &rest[n..];
            }
            let (events, _) = reads(&mut b, 10).await;
            (sizes, events, a.counters().snapshot())
        })
    });
    let (sizes, events, a) = trace;
    assert_eq!(sizes, [4, 4, 2]);
    assert_eq!(events, [(10, 0)], "the bytes sit in the pipe: one arrival");
    assert_eq!((a.bytes_out, a.writes, a.sent), (10, 3, TEN.to_vec()));
}

#[test]
fn explicit_split_lists_and_one_byte_at_a_time() {
    let trace = over_seeds("split list", |seed| {
        Lab::new("split list").run(seed, |_cx| async move {
            let twenty = [7_u8; 20];
            let list = FaultPlan::new().write(DirPlan::new().split(Split::List(vec![2, 5])));
            let (mut a, _b) = wire(&list, &none());
            let mut sizes = Vec::new();
            let mut rest = &twenty[..];
            while !rest.is_empty() {
                let n = a.write(rest).await.expect("write");
                sizes.push(n);
                rest = &rest[n..];
            }
            let (mut c, mut d) = wire(&none(), &FaultPlan::one_byte_at_a_time());
            c.write_all(TEN).await.expect("write");
            let (events, _) = reads(&mut d, 10).await;
            (sizes, events.len(), d.counters().snapshot().reads)
        })
    });
    assert_eq!(trace, (vec![2, 5, 13], 10, 10));
}

#[test]
fn cuts_split_a_head_exactly_where_the_test_says() {
    let trace = over_seeds("cuts", |seed| {
        Lab::new("cuts").run(seed, |_cx| async move {
            let head = b"GET /a HTTP/1.1\r\n\r\n";
            let plan = FaultPlan::new().read(DirPlan::new().cut_at(5).cut_at(9).cut_at(5));
            let (mut a, mut b) = wire(&none(), &plan);
            a.write_all(head).await.expect("write");
            let (events, _) = reads(&mut b, head.len()).await;
            let wplan = FaultPlan::new().write(DirPlan::new().cut_at(3));
            let (mut c, _d) = wire(&wplan, &none());
            let first = c.write(TEN).await.expect("write");
            let second = c.write(&TEN[first..]).await.expect("write");
            (events, first, second, b.counters().snapshot().received)
        })
    });
    let (events, first, second, received) = trace;
    assert_eq!(events, [(5, 0), (4, 0), (10, 0)]);
    assert_eq!((first, second), (3, 7));
    assert_eq!(received, b"GET /a HTTP/1.1\r\n\r\n");
}

// --- stalls ------------------------------------------------------------------

#[test]
fn a_read_stall_pauses_for_exact_virtual_time() {
    let (trace, end) = {
        let mut end = 0;
        let trace = over_seeds("read stall", |seed| {
            let run = Lab::new("read stall").run(seed, |_cx| async move {
                let plan =
                    FaultPlan::new().read(DirPlan::new().stall_at(4, Duration::from_secs(2)));
                let (mut a, mut b) = wire(&none(), &plan);
                a.write_all(TEN).await.expect("write");
                let (events, _) = reads(&mut b, 10).await;
                (events, b.counters().snapshot().first_byte_at)
            });
            end = run.report.now_nanos;
            run
        });
        (trace, end)
    };
    assert_eq!(trace.0, [(4, 0), (6, 2_000)]);
    assert_eq!(trace.1, Some(Time::ZERO));
    assert_eq!(end, 2_000_000_000, "the run ended when the stall did");
}

#[test]
fn a_two_second_stall_takes_exactly_two_virtual_seconds_in_few_steps() {
    let run = Lab::new("one stall").run(1, |_cx| async move {
        let plan = FaultPlan::new().read(DirPlan::new().stall_at(0, Duration::from_secs(2)));
        let (mut a, mut b) = wire(&none(), &plan);
        a.write_all(TEN).await.expect("write");
        reads(&mut b, 10).await.0
    });
    assert_eq!(run.output, [(10, 2_000)]);
    // Virtual time jumped the whole stall at once: no polling loop burned
    // steps waiting for it.
    assert_eq!(run.report.now_nanos, 2_000_000_000);
    assert!(run.report.steps_total < 200, "{}", run.report.steps_total);
}

#[test]
fn a_write_stall_delays_the_rest_and_the_reader_sees_the_gap() {
    let trace = over_seeds("write stall", |seed| {
        Lab::new("write stall").run(seed, |cx| async move {
            let plan = FaultPlan::new().write(DirPlan::new().stall_at(3, ms(1_500)));
            let (mut a, mut b) = wire(&plan, &none());
            let mut writer = cx
                .spawn(move |_cx| async move {
                    a.write_all(TEN).await.expect("write");
                    (now_ms(), a.counters().snapshot())
                })
                .expect("spawn");
            let (events, _) = reads(&mut b, 10).await;
            let (done_at, a) = writer.join(&cx).await.expect("writer");
            (events, done_at, a.bytes_out, a.writes)
        })
    });
    assert_eq!(trace, (vec![(3, 0), (7, 1_500)], 1_500, 10, 2));
}

#[test]
fn pace_makes_the_pieces_of_a_split_write_arrive_one_by_one() {
    let trace = over_seeds("pace", |seed| {
        Lab::new("pace").run(seed, |cx| async move {
            let plan = FaultPlan::new().write(DirPlan::new().split(Split::Every(2)).pace(ms(10)));
            let (mut a, mut b) = wire(&plan, &none());
            let mut writer = cx
                .spawn(move |_cx| async move { a.write_all(b"abcdef").await.expect("write") })
                .expect("spawn");
            let (events, _) = reads(&mut b, 6).await;
            writer.join(&cx).await.expect("writer");
            events
        })
    });
    assert_eq!(trace, [(2, 0), (2, 10), (2, 20)]);
}

#[test]
fn cancelling_a_stalled_task_wakes_it_before_the_stall_ends() {
    let run = Lab::new("cancel stall").run(1, |cx| async move {
        let plan = FaultPlan::new().read(DirPlan::new().stall_at(0, Duration::from_secs(3_600)));
        let (mut a, mut b) = wire(&none(), &plan);
        a.write_all(TEN).await.expect("write");
        let mut reader = cx
            .spawn(move |_cx| async move {
                let mut buf = [0_u8; 8];
                b.read(&mut buf).await.map_err(|e| e.kind())
            })
            .expect("spawn");
        sleep(cx.now(), ms(5)).await;
        reader.abort();
        let outcome = reader.join(&cx).await;
        (outcome.ok(), now_ms())
    });
    let (outcome, at) = run.output;
    assert_eq!(at, 5, "woken at the cancel, not at the end of the stall");
    assert!(
        matches!(outcome, None | Some(Err(io::ErrorKind::Interrupted))),
        "{outcome:?}"
    );
    assert!(
        run.report.now_nanos < 1_000_000_000,
        "{}",
        run.report.now_nanos
    );
}

// --- resets ------------------------------------------------------------------

#[test]
fn a_read_reset_after_k_bytes_fails_both_ends_and_loses_the_rest() {
    let trace = over_seeds("read reset", |seed| {
        Lab::new("read reset").run(seed, |_cx| async move {
            let plan = FaultPlan::new().read(DirPlan::new().reset_after(17));
            let (mut a, mut b) = wire(&none(), &plan);
            a.write_all(&[9_u8; 40]).await.expect("write");
            let (events, end) = reads(&mut b, 40).await;
            let again = b.read(&mut [0_u8; 4]).await.map_err(|e| e.kind());
            let a_write = a.write(b"more").await.map_err(|e| e.kind());
            let a_read = a.read(&mut [0_u8; 4]).await.map_err(|e| e.kind());
            (events, end, again, a_write, a_read, b.counters().snapshot())
        })
    });
    let (events, end, again, a_write, a_read, b) = trace;
    assert_eq!(events, [(17, 0)]);
    assert_eq!(end, Err(io::ErrorKind::ConnectionReset));
    assert_eq!(again, Err(io::ErrorKind::ConnectionReset));
    assert_eq!(a_write, Err(io::ErrorKind::ConnectionReset));
    assert_eq!(a_read, Err(io::ErrorKind::ConnectionReset));
    assert_eq!(
        (b.bytes_in, b.error),
        (17, Some(io::ErrorKind::ConnectionReset))
    );
}

#[test]
fn a_reset_uses_the_error_kind_the_test_chose() {
    let trace = over_seeds("reset kind", |seed| {
        Lab::new("reset kind").run(seed, |_cx| async move {
            let plan =
                FaultPlan::new().read(DirPlan::new().reset_after_with(5, io::ErrorKind::TimedOut));
            let (mut a, mut b) = wire(&none(), &plan);
            a.write_all(TEN).await.expect("write");
            let (events, end) = reads(&mut b, 10).await;
            let a_end = a.read(&mut [0_u8; 1]).await.map_err(|e| e.kind());
            (events, end, a_end)
        })
    });
    assert_eq!(trace.0, [(5, 0)]);
    assert_eq!(trace.1, Err(io::ErrorKind::TimedOut));
    assert_eq!(
        trace.2,
        Err(io::ErrorKind::ConnectionReset),
        "the far end sees an RST"
    );
}

#[test]
fn reset_after_zero_fails_the_next_operation() {
    let trace = over_seeds("reset now", |seed| {
        Lab::new("reset now").run(seed, |_cx| async move {
            let plan = FaultPlan::new().write(DirPlan::new().reset_after(0));
            let (mut a, mut b) = wire(&plan, &none());
            let w = a.write(TEN).await.map_err(|e| e.kind());
            let r = b.read(&mut [0_u8; 4]).await.map_err(|e| e.kind());
            (w, r, a.counters().snapshot().bytes_out)
        })
    });
    assert_eq!(
        trace,
        (
            Err(io::ErrorKind::ConnectionReset),
            Err(io::ErrorKind::ConnectionReset),
            0
        )
    );
}

#[test]
fn a_write_reset_discards_what_the_peer_had_not_read() {
    let trace = over_seeds("write reset", |seed| {
        Lab::new("write reset").run(seed, |_cx| async move {
            let plan = FaultPlan::new().write(DirPlan::new().reset_after(17));
            let (mut a, mut b) = wire(&plan, &none());
            let w = a.write_all(&[1_u8; 40]).await.map_err(|e| e.kind());
            let (events, end) = reads(&mut b, 40).await;
            (w, events, end, a.counters().snapshot().bytes_out)
        })
    });
    assert_eq!(trace.0, Err(io::ErrorKind::ConnectionReset));
    assert_eq!(trace.1, []);
    assert_eq!(trace.2, Err(io::ErrorKind::ConnectionReset));
    assert_eq!(trace.3, 17, "17 bytes left the writer");
}

#[test]
fn an_ordered_reset_lets_the_peer_read_what_came_before() {
    let trace = over_seeds("ordered reset", |seed| {
        Lab::new("ordered reset").run(seed, |_cx| async move {
            let plan = FaultPlan::new().write(DirPlan::new().ordered_reset_after(17));
            let (mut a, mut b) = wire(&plan, &none());
            let w = a.write_all(&[1_u8; 40]).await.map_err(|e| e.kind());
            let (events, end) = reads(&mut b, 40).await;
            (w, events, end)
        })
    });
    assert_eq!(trace.0, Err(io::ErrorKind::ConnectionReset));
    assert_eq!(trace.1, [(17, 0)]);
    assert_eq!(trace.2, Err(io::ErrorKind::ConnectionReset));
}

#[test]
fn a_reset_from_the_test_wakes_a_parked_reader_at_that_virtual_time() {
    let trace = over_seeds("reset handle", |seed| {
        Lab::new("reset handle").run(seed, |cx| async move {
            let (a, mut b) = wire(&none(), &none());
            let handle = a.get_ref().handle();
            let mut resetter = cx
                .spawn(move |cx| async move {
                    sleep(cx.now(), ms(3)).await;
                    handle.reset_now(io::ErrorKind::ConnectionAborted);
                })
                .expect("spawn");
            let r = b.read(&mut [0_u8; 4]).await.map_err(|e| e.kind());
            let at = now_ms();
            resetter.join(&cx).await.expect("resetter");
            let mut a = a;
            let own = a.write(b"x").await.map_err(|e| e.kind());
            (r, at, own)
        })
    });
    assert_eq!(
        trace,
        (
            Err(io::ErrorKind::ConnectionReset),
            3,
            Err(io::ErrorKind::ConnectionAborted)
        )
    );
}

// --- clean closes, half-close, write then drop -------------------------------------

#[test]
fn a_clean_read_close_gives_eof_after_k_bytes_and_writes_still_work() {
    let trace = over_seeds("read close", |seed| {
        Lab::new("read close").run(seed, |_cx| async move {
            let plan = FaultPlan::new().read(DirPlan::new().close_after(6));
            let (mut a, mut b) = wire(&none(), &plan);
            a.write_all(TEN).await.expect("write");
            let (events, end) = reads(&mut b, 10).await;
            let eof = b.read(&mut [0_u8; 4]).await.expect("eof");
            b.write_all(b"back").await.expect("b still writes");
            let (back, _) = reads(&mut a, 4).await;
            (events, end, eof, back, b.counters().snapshot().eof_at)
        })
    });
    assert_eq!(trace.0, [(6, 0)]);
    assert_eq!(trace.1, Ok(()));
    assert_eq!(trace.2, 0);
    assert_eq!(trace.3, [(4, 0)]);
    assert_eq!(trace.4, Some(Time::ZERO));
}

#[test]
fn a_clean_write_close_is_a_half_close_the_peer_reads_as_eof() {
    let trace = over_seeds("write close", |seed| {
        Lab::new("write close").run(seed, |cx| async move {
            let plan = FaultPlan::new().write(DirPlan::new().close_after(4));
            let (mut a, mut b) = wire(&plan, &none());
            let w = a.write_all(TEN).await.map_err(|e| e.kind());
            let (events, end) = reads(&mut b, 10).await;
            let eof = b.read(&mut [0_u8; 4]).await.expect("eof");
            // Half-close: a's read side is still open, and b may still write.
            let mut writer = cx
                .spawn(move |cx| async move {
                    sleep(cx.now(), ms(7)).await;
                    b.write_all(b"late").await.expect("write");
                    b
                })
                .expect("spawn");
            let (late, _) = reads(&mut a, 4).await;
            let _b = writer.join(&cx).await.expect("writer");
            (w, events, end, eof, late, a.counters().snapshot().bytes_out)
        })
    });
    assert_eq!(trace.0, Err(io::ErrorKind::BrokenPipe));
    assert_eq!(trace.1, [(4, 0)]);
    assert_eq!(trace.2, Ok(()));
    assert_eq!(trace.3, 0);
    assert_eq!(trace.4, [(4, 7)]);
    assert_eq!(trace.5, 4);
}

#[test]
fn write_then_drop_is_a_clean_eof_or_an_rst_by_plan() {
    let trace = over_seeds("write then drop", |seed| {
        Lab::new("write then drop").run(seed, |_cx| async move {
            let (mut a, mut b) = wire(&none(), &none());
            a.write_all(b"hello").await.expect("write");
            drop(a);
            let (clean, clean_end) = reads(&mut b, 100).await;

            let rst = FaultPlan::new().on_drop(DropMode::Reset);
            let (mut c, mut d) = wire(&rst, &none());
            c.write_all(b"hello").await.expect("write");
            drop(c);
            let (reset, reset_end) = reads(&mut d, 100).await;
            (clean, clean_end, reset, reset_end)
        })
    });
    assert_eq!(trace.0, [(5, 0)]);
    assert_eq!(
        trace.1,
        Ok(()),
        "a plain drop is a clean EOF after the bytes"
    );
    assert_eq!(trace.2, []);
    assert_eq!(trace.3, Err(io::ErrorKind::ConnectionReset));
}

// --- the virtual network ------------------------------------------------------------

const ORIGIN: &str = "192.0.2.10:80";
const PROXY: &str = "127.0.0.1:8080";
const REQUEST: &[u8] = b"GET /fault HTTP/1.1\r\nhost: origin.test\r\n\r\n";
const FORWARDED: &[u8] =
    b"GET http://192.0.2.10/a HTTP/1.1\r\nhost: 192.0.2.10\r\nconnection: close\r\n\r\n";

#[test]
fn the_origin_received_exactly_the_first_17_bytes_then_the_reset() {
    let net = VirtualNet::new();
    let origin = net.peer(addr(ORIGIN), Peer::silent());
    net.fault_peer(
        addr(ORIGIN),
        FaultPlan::new().read(DirPlan::new().reset_after(17)),
    );
    let task_net = net;
    let run = Lab::new("origin reset").run(1, move |cx| async move {
        let peers = task_net.start(&cx).expect("start");
        let mut s = task_net
            .dial(&cx, addr(ORIGIN), Duration::from_secs(1))
            .await
            .expect("dial");
        s.write_all(REQUEST).await.expect("write");
        let reply = s.read(&mut [0_u8; 16]).await.map_err(|e| e.kind());
        peers.stop(&cx).await;
        reply
    });
    assert_eq!(run.output, Err(io::ErrorKind::ConnectionReset));
    let conn = &origin.connections()[0];
    assert_eq!(conn.far.bytes_in, 17);
    assert_eq!(conn.far.received, &REQUEST[..17]);
    assert_eq!(conn.far.error, Some(io::ErrorKind::ConnectionReset));
    assert_eq!(
        (conn.near.bytes_out, conn.near.bytes_in),
        (REQUEST.len() as u64, 0)
    );
    assert_eq!(origin.bytes_received(), 17);
}

#[test]
fn a_fault_on_the_engines_dialled_end_is_counted_as_what_crossed() {
    let net = VirtualNet::new();
    let origin = net.peer(addr(ORIGIN), Peer::silent());
    net.fault_dialer(
        addr(ORIGIN),
        FaultPlan::new().write(DirPlan::new().ordered_reset_after(17)),
    );
    let task_net = net;
    Lab::new("dialled end reset").run(1, move |cx| async move {
        let peers = task_net.start(&cx).expect("start");
        let mut s = task_net
            .dial(&cx, addr(ORIGIN), Duration::from_secs(1))
            .await
            .expect("dial");
        let w = s.write_all(REQUEST).await.map_err(|e| e.kind());
        assert_eq!(w, Err(io::ErrorKind::ConnectionReset));
        // Let the origin's task read what was sent before the reset.
        sleep(cx.now(), ms(10)).await;
        peers.stop(&cx).await;
    });
    let conn = &origin.connections()[0];
    assert_eq!(conn.near.bytes_out, 17, "17 bytes left the engine's end");
    assert_eq!(conn.far.received, &REQUEST[..17]);
    assert_eq!(conn.far.error, Some(io::ErrorKind::ConnectionReset));
}

#[test]
fn a_rule_can_pick_the_nth_connection_or_one_id() {
    let net = VirtualNet::new();
    let origin = net.peer(addr(ORIGIN), Peer::silent());
    net.fault(
        addr(ORIGIN),
        End::Far,
        ConnSel::Nth(1),
        FaultPlan::new().read(DirPlan::new().reset_after(5)),
    );
    net.fault(
        addr(ORIGIN),
        End::Far,
        ConnSel::Id(ConnId(3)),
        FaultPlan::new().read(DirPlan::new().close_after(8)),
    );
    let task_net = net;
    Lab::new("nth rule").run(1, move |cx| async move {
        let peers = task_net.start(&cx).expect("start");
        for _ in 0..3 {
            let mut s = task_net
                .dial(&cx, addr(ORIGIN), Duration::from_secs(1))
                .await
                .expect("dial");
            s.write_all(REQUEST).await.expect("write");
            AsyncWriteExt::shutdown(&mut s).await.expect("shutdown");
            let _ = s.read(&mut [0_u8; 1]).await;
        }
        peers.stop(&cx).await;
    });
    let got: Vec<u64> = origin
        .connections()
        .iter()
        .map(|c| c.far.bytes_in)
        .collect();
    assert_eq!(got, [REQUEST.len() as u64, 5, 8]);
}

// --- seeded plans ------------------------------------------------------------------------

#[test]
fn a_seeded_plan_is_identical_for_a_seed_and_differs_across_seeds() {
    let spec = RandomSpec::default();
    let mut shown = std::collections::BTreeSet::new();
    for seed in 0..20 {
        let plan = FaultPlan::random(seed, &spec);
        assert_eq!(plan, FaultPlan::random(seed, &spec), "seed {seed}");
        assert_eq!(plan.to_string(), FaultPlan::random(seed, &spec).to_string());
        assert!(
            plan.keeps_content(),
            "default spec has no terminal faults: {plan}"
        );
        shown.insert(plan.to_string());
    }
    assert_eq!(shown.len(), 20, "20 seeds, 20 plans");
    let hard = RandomSpec {
        terminal_percent: 100,
        ..RandomSpec::default()
    };
    assert!((0..20).all(|s| FaultPlan::random(s, &hard).read.ends_early()));
}

/// Sends 300 patterned bytes each way across a wire with random plans at both
/// ends and returns what each side received.
fn exchange(seed: u64, spec: &RandomSpec) -> (FaultPlan, FaultPlan, Vec<u8>, Vec<u8>, u64) {
    let (pa, pb) = (
        FaultPlan::random(seed, spec),
        FaultPlan::random(seed ^ 0xA5A5_A5A5, spec),
    );
    let (plan_a, plan_b) = (pa.clone(), pb.clone());
    let run = Lab::new("exchange").run(seed, move |cx| async move {
        let (mut a, mut b) = wire(&plan_a, &plan_b);
        let data: Vec<u8> = (0..300_u16)
            .map(|i| u8::try_from(i * 7 % 251).unwrap_or(0))
            .collect();
        let (da, db) = (
            data.clone(),
            data.iter().rev().copied().collect::<Vec<u8>>(),
        );
        let mut ta = cx
            .spawn(move |_cx| async move {
                a.write_all(&da).await.expect("a write");
                let mut got = vec![0_u8; 300];
                a.read_exact(&mut got).await.expect("a read");
                got
            })
            .expect("spawn a");
        let mut tb = cx
            .spawn(move |_cx| async move {
                b.write_all(&db).await.expect("b write");
                let mut got = vec![0_u8; 300];
                b.read_exact(&mut got).await.expect("b read");
                got
            })
            .expect("spawn b");
        let got_a = ta.join(&cx).await.expect("a");
        let got_b = tb.join(&cx).await.expect("b");
        (got_a, got_b)
    });
    (pa, pb, run.output.0, run.output.1, run.report.now_nanos)
}

#[test]
fn any_plan_without_reset_or_early_close_delivers_exactly_the_bytes_sent() {
    let spec = RandomSpec::default();
    let sent: Vec<u8> = (0..300_u16)
        .map(|i| u8::try_from(i * 7 % 251).unwrap_or(0))
        .collect();
    let reversed: Vec<u8> = sent.iter().rev().copied().collect();
    let mut stalled = 0;
    for seed in 0..200 {
        let (pa, pb, got_a, got_b, end) = exchange(seed, &spec);
        // `a` reads what `b` sent and the other way round.
        assert_eq!(
            got_a, reversed,
            "seed {seed}: a read wrong bytes\n a: {pa}\n b: {pb}"
        );
        assert_eq!(
            got_b, sent,
            "seed {seed}: b read wrong bytes\n a: {pa}\n b: {pb}"
        );
        // The same seed replays to the same plans and the same end time.
        let again = exchange(seed, &spec);
        assert_eq!((again.0, again.1, again.4), (pa, pb, end), "seed {seed}");
        stalled += usize::from(end > 0);
    }
    assert!(stalled > 50, "plans must exercise stalls: {stalled} of 200");
}

#[test]
fn seed_loop_determinism_with_plans_drawn_from_the_lab_seed() {
    let summary = SeedLoop::new(0..20)
        .min_distinct_schedules(1)
        .check(|seed| {
            Lab::new("seeded plans")
                .workers(2)
                .run(seed, move |cx| async move {
                    let spec = RandomSpec::default();
                    let plan = FaultPlan::random(seed, &spec);
                    let (mut a, mut b) = wire(&none(), &plan);
                    let mut writer = cx
                        .spawn(move |_cx| async move {
                            a.write_all(&[5_u8; 120]).await.expect("write");
                        })
                        .expect("spawn");
                    let (events, end) = reads(&mut b, 120).await;
                    writer.join(&cx).await.expect("writer");
                    (plan.to_string(), events, end)
                })
        });
    assert!(summary.distinct_traces >= 15, "{summary:?}");
}

// --- the engine's stand-in handler ----------------------------------------------------------

/// The engine's real `serve` with the production `Dispatcher` on the virtual
/// listener (as in the vnet tests); `setup` attaches faults before it starts.
/// Returns each reply's first line and the net.
fn engine_run(
    seed: u64,
    net: VirtualNet,
    requests: &'static [&'static [u8]],
) -> (VirtualNet, Vec<String>) {
    let task_net = net.clone();
    let run = Lab::new("engine under faults")
        .workers(2)
        .run(seed, move |cx| async move {
            let net = task_net;
            let peers = net.start(&cx).expect("start");
            let listener = net.listen(addr(PROXY));
            let ctx = Arc::new(ConnContext::new(
                LabClock::default().shared(),
                Arc::new(NoResolver),
                Arc::new(net.clone()),
                ConnSettings::new(Duration::from_secs(5), Duration::from_secs(7)),
            ));
            let config = ServeConfig {
                max_connections: 16,
                shutdown_grace: Duration::from_secs(1),
                regions: RegionMode::Shared,
            };
            let stats = Arc::new(ListenerStats::default());
            let shutdown = Arc::new(ShutdownController::new());
            let mut rx = shutdown.subscribe();
            let serve_stats = Arc::clone(&stats);
            let mut serve = cx
                .spawn(move |scx| async move {
                    name_task(&scx, "serve");
                    listener::serve(
                        &scx,
                        listener,
                        Arc::new(Dispatcher),
                        ctx,
                        config,
                        serve_stats,
                        async move { rx.wait().await },
                    )
                    .await
                })
                .expect("spawn serve");
            let mut lines = Vec::new();
            for request in requests {
                let mut client = net.client(addr(PROXY)).expect("client");
                let _ = client.write_all(request).await;
                let mut reply = Vec::new();
                let _ = client.read_to_end(&mut reply).await;
                let reply = String::from_utf8_lossy(&reply).into_owned();
                lines.push(reply.lines().next().unwrap_or_default().to_owned());
                // A reset reaches the client before the engine's task has
                // finished; give it virtual time to end the connection itself.
                sleep(cx.now(), ms(50)).await;
            }
            shutdown.shutdown();
            let report = serve.join(&cx).await.expect("serve task").expect("serve");
            assert_eq!(report.stopped, Stopped::Shutdown);
            assert!(
                report.quiescent,
                "the engine hung on a faulty client: {report:?}"
            );
            assert_eq!(stats.snapshot().ended(), requests.len() as u64);
            peers.stop(&cx).await;
            lines
        });
    (net, run.output)
}

#[test]
fn the_engine_serves_a_one_byte_at_a_time_client_end_to_end() {
    static REQUESTS: &[&[u8]] = &[FORWARDED];
    for seed in 0..5 {
        let net = VirtualNet::new();
        net.peer(addr(ORIGIN), Peer::http(HttpPeer::new()));
        let one = FaultPlan::one_byte_at_a_time();
        // The client, the engine's accepted end, and the engine's dialled end.
        net.fault_dialer(addr(PROXY), one.clone());
        net.fault_peer(addr(PROXY), one.clone());
        net.fault_dialer(addr(ORIGIN), one);
        let (net, lines) = engine_run(seed, net, REQUESTS);
        assert_eq!(lines, ["HTTP/1.1 200 OK"], "seed {seed}");
        let conns = net.connections();
        let engine_end = &conns[0].far;
        assert_eq!(engine_end.received, FORWARDED);
        assert_eq!(
            engine_end.reads,
            FORWARDED.len() as u64,
            "one byte per read"
        );
        let origin = net.handle(addr(ORIGIN));
        // bn-2g9: the proxy loop sends it in origin form and keeps its own
        // upstream connection (hop-by-hop `connection` is its own).
        assert_eq!(
            origin.connections()[0].far.received,
            b"GET /a HTTP/1.1\r\nhost: 192.0.2.10\r\nconnection: keep-alive\r\n\r\n"
        );
        assert_eq!(origin.requests().len(), 1);
    }
}

#[test]
fn the_engine_survives_a_reset_in_the_middle_of_the_head() {
    static REQUESTS: &[&[u8]] = &[FORWARDED];
    for (name, far, near) in [
        (
            "engine end resets",
            FaultPlan::new().read(DirPlan::new().reset_after(20)),
            none(),
        ),
        (
            "client resets",
            none(),
            FaultPlan::new().write(DirPlan::new().ordered_reset_after(20)),
        ),
    ] {
        for seed in 0..5 {
            let net = VirtualNet::new();
            net.peer(addr(ORIGIN), Peer::http(HttpPeer::new()));
            net.fault_peer(addr(PROXY), far.clone());
            net.fault_dialer(addr(PROXY), near.clone());
            let (net, lines) = engine_run(seed, net, REQUESTS);
            assert_eq!(lines, [""], "{name}, seed {seed}: no reply to a cut head");
            let conns = net.connections();
            let engine_end: &EndStats = &conns[0].far;
            assert_eq!(engine_end.received, &FORWARDED[..20], "{name}");
            assert_eq!(
                engine_end.error,
                Some(io::ErrorKind::ConnectionReset),
                "{name}"
            );
            net.assert_no_peer_reached();
        }
    }
}

#[test]
fn the_engine_answers_a_connect_whose_hello_arrived_with_it() {
    // The engine's stand-in handler gets the CONNECT head and the bytes after
    // it from one read; it must not hang whether or not it understands them.
    let early = EarlyHello::with_default_config("example.test:443").expect("hello");
    let bytes: &'static [u8] = Box::leak(early.bytes().into_boxed_slice());
    let requests: &'static [&'static [u8]] = Box::leak(vec![bytes].into_boxed_slice());
    let (net, lines) = engine_run(1, VirtualNet::new(), requests);
    assert_eq!(lines.len(), 1);
    let received = &net.connections()[0].far.received;
    assert!(!received.is_empty() && bytes.starts_with(received));
}
