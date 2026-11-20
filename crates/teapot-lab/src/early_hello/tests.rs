//! Early-ClientHello tests: the bytes are real rustls output, the CONNECT
//! head and the hello go out in one write, and the variants cut where asked.

use std::net::SocketAddr;
use std::sync::Mutex;

use asupersync::io::AsyncReadExt;
use asupersync::time::sleep;

use super::*;
use crate::driver::Lab;
use crate::fault::{DirPlan, FaultPlan};
use crate::peer::Peer;
use crate::vnet::VirtualNet;

const AUTHORITY: &str = "example.test:443";
const HEAD: &[u8] = b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n";

fn early() -> EarlyHello {
    EarlyHello::with_default_config(AUTHORITY).expect("early hello")
}

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("test address")
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

#[test]
fn the_hello_is_a_real_tls_client_hello_for_the_host() {
    let e = early();
    assert_eq!(e.head, HEAD);
    let h = &e.hello;
    assert_eq!(&h[..2], [0x16, 0x03], "a TLS handshake record");
    let record_len = usize::from(u16::from_be_bytes([h[3], h[4]]));
    assert_eq!(record_len, h.len() - 5, "one whole record");
    assert_eq!(h[5], 0x01, "a ClientHello");
    assert!(
        h.windows(b"example.test".len())
            .any(|w| w == b"example.test"),
        "the SNI names the host"
    );
    assert_eq!(e.bytes(), [HEAD, h.as_slice()].concat());
    assert_eq!(e.head_len(), HEAD.len());
}

#[test]
fn authorities_parse_or_fail_typed() {
    for ok in ["127.0.0.1:443", "[::1]:8443", "a.b.test:1"] {
        assert!(EarlyHello::with_default_config(ok).is_ok(), "{ok}");
    }
    for bad in ["nonsense", ":443", "host:port", "host:99999"] {
        assert!(
            matches!(
                EarlyHello::with_default_config(bad),
                Err(EarlyHelloError::Authority(_))
            ),
            "{bad}"
        );
    }
    let with_header = EarlyHello::new(
        AUTHORITY,
        &[("Proxy-Connection", "keep-alive")],
        Arc::new(default_client_config().expect("config")),
    )
    .expect("hello");
    assert!(
        with_header
            .head
            .ends_with(b"Proxy-Connection: keep-alive\r\n\r\n")
    );
}

#[test]
fn the_variants_cut_where_they_say() {
    let e = early();
    let all = e.bytes();
    let sizes = |steps: &[ClientStep]| -> Vec<usize> {
        steps
            .iter()
            .filter_map(|s| match s {
                ClientStep::Write(b) => Some(b.len()),
                ClientStep::Pause(_) => None,
            })
            .collect()
    };
    assert_eq!(e.one_write(), [ClientStep::Write(all.clone())]);
    assert_eq!(
        sizes(&e.head_then_hello(ms(5))),
        [HEAD.len(), e.hello.len()]
    );
    assert_eq!(sizes(&e.split_in_head(10, ms(5))), [10, all.len() - 10]);
    assert_eq!(
        sizes(&e.split_in_hello(7, ms(5))),
        [HEAD.len() + 7, e.hello.len() - 7]
    );
    assert_eq!(sizes(&e.split_at(33, Duration::ZERO)), [33, all.len() - 33]);
    assert_eq!(e.split_at(0, ms(1)).len(), 1);
    assert_eq!(e.split_at(all.len(), ms(1)).len(), 1);
    // A pause sits between the two writes, and no bytes are lost or reordered.
    let steps = e.split_in_hello(7, ms(5));
    assert_eq!(steps[1], ClientStep::Pause(ms(5)));
    let joined: Vec<u8> = steps
        .iter()
        .filter_map(|s| match s {
            ClientStep::Write(b) => Some(b.clone()),
            ClientStep::Pause(_) => None,
        })
        .flatten()
        .collect();
    assert_eq!(joined, all);
}

/// A peer that records the size of each read it gets, until the client closes.
fn recording_peer(log: &Arc<Mutex<Vec<(usize, u64)>>>) -> Peer {
    let log = Arc::clone(log);
    Peer::handler(move |_cx, mut conn| {
        let log = Arc::clone(&log);
        async move {
            let mut buf = vec![0_u8; 4096];
            while let Ok(n) = conn.stream.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let at = crate::counting::virtual_now().map_or(0, |t| t.as_nanos() / 1_000_000);
                log.lock().expect("log").push((n, at));
            }
        }
    })
}

#[test]
fn the_head_and_the_hello_go_out_in_one_write_and_arrive_in_one_read() {
    let e = early();
    let total = e.bytes().len();
    let log = Arc::new(Mutex::new(Vec::new()));
    let net = VirtualNet::new();
    let peer = net.peer(addr("192.0.2.10:443"), recording_peer(&log));
    let task_net = net;
    let steps = e.one_write();
    let run = Lab::new("early hello one write").run(1, move |cx| async move {
        let peers = task_net.start(&cx).expect("start");
        let mut client = task_net.client(addr("192.0.2.10:443")).expect("client");
        play_client(&cx, &mut client, &steps).await.expect("play");
        let snapshot = client.counters().snapshot();
        // Let the peer's task read before the client closes.
        sleep(cx.now(), ms(20)).await;
        drop(client);
        peers.stop(&cx).await;
        snapshot
    });
    let client = run.output;
    // The unit test the bone asks for: one write call carried both.
    assert_eq!((client.writes, client.bytes_out), (1, total as u64));
    assert_eq!(client.sent, e.bytes());
    assert_eq!(*log.lock().expect("log"), [(total, 0)]);
    assert_eq!(peer.bytes_received(), total as u64);
}

#[test]
fn a_cut_on_the_receiving_end_splits_one_write_exactly_at_the_head() {
    let e = early();
    let log = Arc::new(Mutex::new(Vec::new()));
    let net = VirtualNet::new();
    net.peer(addr("192.0.2.10:443"), recording_peer(&log));
    net.fault_peer(
        addr("192.0.2.10:443"),
        FaultPlan::new().read(DirPlan::new().cut_at(e.head_len() as u64)),
    );
    let task_net = net;
    let steps = e.one_write();
    Lab::new("early hello cut").run(1, move |cx| async move {
        let peers = task_net.start(&cx).expect("start");
        let mut client = task_net.client(addr("192.0.2.10:443")).expect("client");
        play_client(&cx, &mut client, &steps).await.expect("play");
        // Let the peer's task read before the client closes.
        sleep(cx.now(), ms(20)).await;
        drop(client);
        peers.stop(&cx).await;
    });
    assert_eq!(
        *log.lock().expect("log"),
        [(e.head_len(), 0), (e.hello.len(), 0)],
        "one write, two reads, cut exactly where the head ends"
    );
}

#[test]
fn split_variants_arrive_as_separate_events_in_virtual_time() {
    let e = early();
    let log = Arc::new(Mutex::new(Vec::new()));
    let net = VirtualNet::new();
    net.peer(addr("192.0.2.10:443"), recording_peer(&log));
    let task_net = net;
    let steps = e.split_in_head(12, ms(4));
    Lab::new("early hello split in head").run(1, move |cx| async move {
        let peers = task_net.start(&cx).expect("start");
        let mut client = task_net.client(addr("192.0.2.10:443")).expect("client");
        play_client(&cx, &mut client, &steps).await.expect("play");
        // Let the peer's task read before the client closes.
        sleep(cx.now(), ms(20)).await;
        drop(client);
        peers.stop(&cx).await;
    });
    assert_eq!(
        *log.lock().expect("log"),
        [(12, 0), (e.bytes().len() - 12, 4)]
    );
}
