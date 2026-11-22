//! Lab PKI tests: same seed gives the same bytes, different seeds differ, each
//! negative variant fails rustls verification with its own error, validity
//! follows the lab clock, and a TLS exchange over the virtual network is
//! identical for a seed under the seed loop (the bn-1gh acceptance runs).

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::process::Command;
use std::time::Duration;

use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use asupersync::time::sleep;
use asupersync::tls::TlsConnector;
use rustls::pki_types::ServerName;
use rustls::{CertificateError, ClientConnection, ServerConnection};
use teapot_engine::clock::Clock;
use teapot_engine::upstream::dial::Dial;
use time::macros::datetime;

use super::*;
use crate::clock::{DEFAULT_BASE, LabClock, ManualClock};
use crate::driver::{Lab, Run};
use crate::fault::{DirPlan, FaultPlan};
use crate::seed_loop::SeedLoop;
use crate::split::Split;
use crate::vnet::VirtualNet;

fn manual() -> (ManualClock, SharedClock) {
    let clock = ManualClock::new(DEFAULT_BASE);
    let shared = clock.shared();
    (clock, shared)
}

/// A whole handshake between a client and a server config, in memory. The
/// first error either side reports.
fn handshake(client: ClientConfig, server: ServerConfig, name: &str) -> Result<(), rustls::Error> {
    let name = ServerName::try_from(name.to_owned()).expect("server name");
    let mut client = ClientConnection::new(Arc::new(client), name)?;
    let mut server = ServerConnection::new(Arc::new(server))?;
    for _ in 0..16 {
        let mut wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire).expect("write to vec");
        }
        server
            .read_tls(&mut wire.as_slice())
            .expect("read from slice");
        server.process_new_packets()?;
        let mut wire = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut wire).expect("write to vec");
        }
        client
            .read_tls(&mut wire.as_slice())
            .expect("read from slice");
        client.process_new_packets()?;
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    panic!("handshake did not finish");
}

fn cert_error(result: Result<(), rustls::Error>) -> CertificateError {
    match result {
        Err(rustls::Error::InvalidCertificate(error)) => error,
        other => panic!("expected a certificate error, got {other:?}"),
    }
}

fn check(pki: &LabPki, host: &str, variant: Variant) -> Result<(), rustls::Error> {
    handshake(
        pki.client_config().expect("client"),
        pki.server_config(host, variant).expect("server"),
        host,
    )
}

#[test]
fn same_seed_gives_identical_certificate_bytes() {
    for seed in [0, 1, 7, u64::MAX] {
        let (_, clock) = manual();
        let a = LabPki::new(seed, Arc::clone(&clock)).expect("a");
        let b = LabPki::new(seed, clock).expect("b");
        assert_eq!(
            a.root().cert_der(),
            b.root().cert_der(),
            "root, seed {seed}"
        );
        assert_eq!(
            a.untrusted_root().cert_der(),
            b.untrusted_root().cert_der(),
            "untrusted root, seed {seed}"
        );
        for variant in Variant::ALL {
            for host in ["origin.test", "192.0.2.10", "2001:db8::1"] {
                let (x, y) = (
                    a.leaf(host, variant).expect("x"),
                    b.leaf(host, variant).expect("y"),
                );
                assert_eq!(x.leaf_der(), y.leaf_der(), "{variant:?} {host} seed {seed}");
            }
        }
    }
}

#[test]
fn different_seeds_and_different_roles_differ() {
    let (_, clock) = manual();
    let a = LabPki::new(1, Arc::clone(&clock)).expect("a");
    let b = LabPki::new(2, clock).expect("b");
    assert_ne!(a.root().cert_der(), b.root().cert_der());
    assert_ne!(a.root().spki_der(), b.root().spki_der());
    assert_ne!(
        a.leaf("origin.test", Variant::Valid).expect("a").leaf_der(),
        b.leaf("origin.test", Variant::Valid).expect("b").leaf_der()
    );
    // Within one seed: root and untrusted root, names, and variants all differ.
    assert_ne!(a.root().cert_der(), a.untrusted_root().cert_der());
    let ders: BTreeSet<Vec<u8>> = ["a.test", "b.test"]
        .into_iter()
        .flat_map(|host| Variant::ALL.into_iter().map(move |variant| (host, variant)))
        .map(|(host, variant)| a.leaf(host, variant).expect("leaf").leaf_der().to_vec())
        .collect();
    // Both names share one wrong-name leaf (issued for the same wrong name).
    assert_eq!(ders.len(), 9);
}

#[test]
fn certificate_sizes_do_not_depend_on_the_seed() {
    // The 1-in-128 serial shortening and the 70 to 72 byte ECDSA signatures
    // are what made sizes vary; 300 seeds would show either.
    let (_, clock) = manual();
    let mut lengths = BTreeSet::new();
    for seed in 0..300 {
        let pki = LabPki::new(seed, Arc::clone(&clock)).expect("pki");
        let leaf = pki.valid_leaf("origin.test").expect("leaf");
        lengths.insert((
            pki.root().cert_der().len(),
            pki.untrusted_root().cert_der().len(),
            leaf.leaf_der().len(),
        ));
    }
    assert_eq!(lengths.len(), 1, "sizes seen: {lengths:?}");
}

#[test]
fn valid_leaf_verifies_for_dns_and_ip() {
    let (_, clock) = manual();
    let pki = LabPki::new(5, clock).expect("pki");
    for host in ["origin.test", "192.0.2.10", "2001:db8::1"] {
        check(&pki, host, Variant::Valid).unwrap_or_else(|e| panic!("{host}: {e}"));
    }
}

#[test]
fn each_negative_variant_fails_with_its_own_error() {
    let (_, clock) = manual();
    let pki = LabPki::new(5, clock).expect("pki");
    for host in ["origin.test", "192.0.2.10"] {
        assert!(
            matches!(
                cert_error(check(&pki, host, Variant::Expired)),
                CertificateError::Expired | CertificateError::ExpiredContext { .. }
            ),
            "expired {host}"
        );
        assert!(
            matches!(
                cert_error(check(&pki, host, Variant::NotYetValid)),
                CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. }
            ),
            "not yet valid {host}"
        );
        assert!(
            matches!(
                cert_error(check(&pki, host, Variant::WrongName)),
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
            ),
            "wrong name {host}"
        );
        assert!(
            matches!(
                cert_error(check(&pki, host, Variant::UntrustedRoot)),
                CertificateError::UnknownIssuer
            ),
            "untrusted root {host}"
        );
    }
}

#[test]
fn the_untrusted_root_is_fine_once_trusted() {
    let (_, clock) = manual();
    let pki = LabPki::new(5, clock).expect("pki");
    let client = pki
        .client_config_trusting(&[pki.untrusted_root().cert_der().clone()])
        .expect("client");
    let server = pki
        .server_config("origin.test", Variant::UntrustedRoot)
        .expect("server");
    handshake(client, server, "origin.test").expect("trusted rogue root verifies");
}

#[test]
fn validity_follows_the_clock() {
    let (clock, shared) = manual();
    let pki = LabPki::new(5, shared).expect("pki");
    let leaf = pki.valid_leaf("origin.test").expect("leaf");
    // The leaf lasts 397 days from a day before "now": 396 days ahead.
    assert_eq!(leaf.not_before(), DEFAULT_BASE - time::Duration::days(1));
    assert_eq!(leaf.not_after(), DEFAULT_BASE + time::Duration::days(396));

    let server = |pki: &LabPki| {
        pki.server_config("origin.test", Variant::Valid)
            .expect("server")
    };
    // Configs read the clock at handshake time, so build once and move time.
    let client = Arc::new(pki.client_config().expect("client"));
    let server = Arc::new(server(&pki));
    let run = |client: &Arc<ClientConfig>, server: &Arc<ServerConfig>| {
        let name = ServerName::try_from("origin.test").expect("name");
        let mut c = ClientConnection::new(Arc::clone(client), name).expect("c");
        let mut s = ServerConnection::new(Arc::clone(server)).expect("s");
        for _ in 0..16 {
            let mut wire = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut wire).expect("w");
            }
            s.read_tls(&mut wire.as_slice()).expect("r");
            s.process_new_packets()?;
            let mut wire = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut wire).expect("w");
            }
            c.read_tls(&mut wire.as_slice()).expect("r");
            c.process_new_packets()?;
            if !c.is_handshaking() && !s.is_handshaking() {
                return Ok(());
            }
        }
        Err(rustls::Error::General("unfinished".into()))
    };
    run(&client, &server).expect("valid now");
    clock.advance(Duration::from_hours(395 * 24));
    run(&client, &server).expect("valid on day 395");
    clock.advance(Duration::from_hours(48));
    assert!(matches!(
        cert_error(run(&client, &server)),
        CertificateError::Expired | CertificateError::ExpiredContext { .. }
    ));
    assert_eq!(shared_now(&pki), DEFAULT_BASE + time::Duration::days(397));
}

fn shared_now(pki: &LabPki) -> time::OffsetDateTime {
    pki.clock().now_utc()
}

#[test]
fn the_engine_minter_makes_verifiable_leaves_with_stable_sizes() {
    let (_, clock) = manual();
    let sizes: BTreeSet<usize> = (0..40)
        .map(|seed| {
            let pki = LabPki::new(seed, Arc::clone(&clock)).expect("pki");
            let minter = pki.minter();
            let config = ServerConfig::clone(&minter.base_server_config().expect("base"));
            handshake(pki.client_config().expect("client"), config, "minted.test")
                .expect("minted leaf verifies");
            let leaf = minter
                .leaf(&LeafName::from_server_name(b"minted.test").expect("name"))
                .expect("leaf");
            leaf.leaf_der().len()
        })
        .collect();
    assert_eq!(sizes.len(), 1, "{sizes:?}");

    // The same seed mints the same bytes, in a second PKI and minter.
    let a = LabPki::new(3, Arc::clone(&clock)).expect("a").minter();
    let b = LabPki::new(3, clock).expect("b").minter();
    let name = LeafName::from_server_name(b"minted.test").expect("name");
    assert_eq!(
        a.leaf(&name).expect("a").leaf_der(),
        b.leaf(&name).expect("b").leaf_der()
    );
}

// ---- over the virtual network, under the lab ----

const ORIGIN: &str = "192.0.2.10:443";
const HOST: &str = "origin.test";
const DIAL_TIMEOUT: Duration = Duration::from_secs(3);
const CLIENTS: usize = 4;
const REQUESTS: usize = 3;
const MAX_CHUNK: usize = 7;

fn origin() -> SocketAddr {
    ORIGIN.parse().expect("origin address")
}

async fn read_until_end<S: AsyncRead + Unpin>(stream: &mut S, end: &[u8]) -> Vec<u8> {
    let mut got = Vec::new();
    let mut buf = [0_u8; 256];
    while !got.ends_with(end) {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    got
}

/// What one connection looked like at the peer: plaintext requests, and the
/// ciphertext counts at both ends (never the ciphertext bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
struct ConnTrace {
    id: u64,
    sni: Option<String>,
    near_out: u64,
    near_in: u64,
    far_in: u64,
    far_out: u64,
    far_reads: u64,
    far_writes: u64,
    requests: Vec<(usize, u64, String, Vec<u8>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Trace {
    replies: Vec<Vec<Vec<u8>>>,
    conns: Vec<ConnTrace>,
}

fn short_io(seed: u64) -> FaultPlan {
    FaultPlan::new()
        .read(DirPlan::new().split(Split::seeded(seed ^ 0x5eed_0001, MAX_CHUNK)))
        .write(DirPlan::new().split(Split::seeded(seed ^ 0x5eed_0002, MAX_CHUNK)))
}

/// `CLIENTS` TLS clients, each with `REQUESTS` keep-alive requests, to a lab
/// TLS origin, 4 workers, every read and write on both ends at most 7 bytes.
fn tls_scenario(seed: u64, workers: usize) -> Run<Trace> {
    let clock = LabClock::default();
    let pki = LabPki::new(seed, clock.shared()).expect("pki");
    let net = VirtualNet::new();
    net.peer(
        origin(),
        pki.https_peer(HOST, Variant::Valid).expect("peer"),
    );
    net.fault_peer(origin(), short_io(seed));
    net.fault_dialer(origin(), short_io(seed.wrapping_add(1)));
    let task_net = net;
    Lab::new("lab pki tls over vnet")
        .workers(workers)
        .max_steps(2_000_000)
        .run(seed, move |cx| async move {
            let net = task_net;
            let peers = net.start(&cx).expect("start");
            let mut tasks = Vec::new();
            for i in 0..CLIENTS {
                let net = net.clone();
                // Each client has its own config, so none resumes another's
                // session and every connection runs a full handshake.
                let client = pki.client_config().expect("client config");
                tasks.push(
                    cx.spawn(move |cx| async move {
                        crate::driver::name_task(&cx, format!("tls client {i}"));
                        let stream = net.dial(&cx, origin(), DIAL_TIMEOUT).await.expect("dial");
                        let mut tls = TlsConnector::new(client)
                            .connect(HOST, stream)
                            .await
                            .expect("handshake");
                        let mut replies = Vec::new();
                        for n in 0..REQUESTS {
                            let request = format!("GET /{i}/{n} HTTP/1.1\r\nhost: {HOST}\r\n\r\n");
                            tls.write_all(request.as_bytes()).await.expect("write");
                            tls.flush().await.expect("flush");
                            replies.push(read_until_end(&mut tls, b"ok").await);
                        }
                        replies
                    })
                    .expect("spawn"),
                );
            }
            let mut replies = Vec::new();
            for mut task in tasks {
                replies.push(task.join(&cx).await.expect("client task"));
            }
            peers.stop(&cx).await;
            let conns = net
                .connections()
                .into_iter()
                .map(|c| ConnTrace {
                    id: c.id.0,
                    sni: c.sni,
                    near_out: c.near.bytes_out,
                    near_in: c.near.bytes_in,
                    far_in: c.far.bytes_in,
                    far_out: c.far.bytes_out,
                    far_reads: c.far.reads,
                    far_writes: c.far.writes,
                    requests: c
                        .requests
                        .into_iter()
                        .map(|r| (r.index, r.at.as_nanos(), r.target, r.body))
                        .collect(),
                })
                .collect();
            Trace { replies, conns }
        })
}

fn fnv1a(hash: &mut u64, text: &str) {
    for byte in text.bytes() {
        *hash ^= u64::from(byte);
        *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
}

/// The acceptance run: 100 seeds, two runs each, 4 workers, 7-byte I/O.
/// Returns the digest over every run's trace and step count.
fn acceptance_run() -> (u64, crate::seed_loop::SeedLoopSummary) {
    let mut digest = 0xcbf2_9ce4_8422_2325_u64;
    let summary = SeedLoop::new(0..100).check(|seed| {
        let run = tls_scenario(seed, 4);
        // The trace and the step count, not the schedule fingerprint: asupersync
        // hashes the OS thread into `trace_fingerprint`, so it differs between
        // test threads (equal for one seed on one thread, which `SeedLoop`
        // checks) and cannot be compared across processes.
        fnv1a(
            &mut digest,
            &format!("{seed} {:?} {}", run.output, run.schedule().steps),
        );
        run
    });
    (digest, summary)
}

#[test]
fn tls_over_the_virtual_network_is_identical_for_a_seed() {
    let (_, summary) = acceptance_run();
    assert_eq!(summary.seeds, 100);
    assert!(summary.distinct_schedules > 1, "{summary:?}");
}

#[test]
fn the_exchange_is_complete_short_and_has_one_size_for_every_seed() {
    let mut sizes = BTreeSet::new();
    for seed in [0, 1, 2, 3, 4, 5, 6, 7] {
        let run = tls_scenario(seed, 4);
        let trace = run.output;
        assert_eq!(trace.conns.len(), CLIENTS);
        for client in &trace.replies {
            assert_eq!(client.len(), REQUESTS);
            for reply in client {
                assert!(reply.starts_with(b"HTTP/1.1 200 OK"), "{reply:?}");
            }
        }
        for conn in &trace.conns {
            assert_eq!(conn.sni.as_deref(), Some(HOST));
            assert_eq!(conn.requests.len(), REQUESTS);
            // Reads really were short: no read moved more than 7 bytes.
            assert!(
                conn.far_reads >= conn.far_in.div_ceil(MAX_CHUNK as u64),
                "{conn:?}"
            );
            sizes.insert((conn.near_out, conn.near_in, conn.far_in, conn.far_out));
        }
    }
    // Same certificate sizes, same ciphertext counts, whatever the seed.
    assert_eq!(sizes.len(), 1, "ciphertext counts seen: {sizes:?}");
}

/// Prints the acceptance digest; run by `the_digest_is_the_same_in_three_processes`.
#[test]
#[ignore = "child of the_digest_is_the_same_in_three_processes"]
fn digest_child() {
    let (digest, _) = acceptance_run();
    println!("DIGEST={digest:016x}");
}

#[test]
fn the_digest_is_the_same_in_three_processes() {
    let exe = std::env::current_exe().expect("test binary");
    let mut seen = BTreeSet::new();
    // bn-31ks: the three children run at the same time (and the parent's own
    // run below with them); one after another they took about 9 s.
    let children: Vec<_> = (0..3)
        .map(|_| {
            Command::new(&exe)
                .args([
                    "--exact",
                    "pki::tests::digest_child",
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("child process")
        })
        .collect();
    let (digest, _) = acceptance_run();
    for child in children {
        let output = child.wait_with_output().expect("child process");
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(output.status.success(), "child failed: {text}");
        let digest = text
            .lines()
            .find_map(|line| line.split_once("DIGEST=").map(|(_, rest)| rest.trim()))
            .unwrap_or_else(|| panic!("no digest in {text}"))
            .to_owned();
        seen.insert(digest);
    }
    assert_eq!(seen.len(), 1, "digests differ across processes: {seen:?}");
    // And the parent process agrees.
    assert!(
        seen.contains(&format!("{digest:016x}")),
        "{seen:?} vs {digest:016x}"
    );
}

#[test]
fn negative_variants_fail_over_the_virtual_network() {
    for variant in [
        Variant::Expired,
        Variant::NotYetValid,
        Variant::WrongName,
        Variant::UntrustedRoot,
    ] {
        let pki = LabPki::new(9, LabClock::default().shared()).expect("pki");
        let net = VirtualNet::new();
        net.peer(origin(), pki.https_peer(HOST, variant).expect("peer"));
        let client = pki.client_config().expect("client");
        let task_net = net;
        let run = Lab::new("lab pki negative").run(9, move |cx| async move {
            let peers = task_net.start(&cx).expect("start");
            let stream = task_net
                .dial(&cx, origin(), DIAL_TIMEOUT)
                .await
                .expect("dial");
            let result = TlsConnector::new(client).connect(HOST, stream).await;
            let failed = result.is_err();
            drop(result);
            peers.stop(&cx).await;
            failed
        });
        assert!(run.output, "{variant:?} should fail verification");
    }
}

#[test]
fn virtual_time_past_expiry_fails_verification() {
    let clock = LabClock::default();
    let pki = LabPki::new(11, clock.shared()).expect("pki");
    let net = VirtualNet::new();
    net.peer(
        origin(),
        pki.https_peer(HOST, Variant::Valid).expect("peer"),
    );
    let client = pki.client_config().expect("client");
    let task_net = net;
    let run = Lab::new("lab pki expiry").run(11, move |cx| async move {
        let peers = task_net.start(&cx).expect("start");
        let mut outcomes = Vec::new();
        // Day 0 and day 395 verify; day 397 (virtual) is past the leaf's end.
        for days in [0_u64, 395, 2] {
            sleep(cx.now(), Duration::from_hours(days * 24)).await;
            let stream = task_net
                .dial(&cx, origin(), DIAL_TIMEOUT)
                .await
                .expect("dial");
            let result = TlsConnector::new(client.clone())
                .connect(HOST, stream)
                .await;
            outcomes.push(result.is_ok());
        }
        peers.stop(&cx).await;
        outcomes
    });
    assert_eq!(run.output, [true, true, false]);
}

#[test]
fn base_date_is_what_the_roots_are_dated_from() {
    // The roots start ROOT_AGE before the lab clock's base and not at the wall
    // clock (the base is in 2030).
    let clock = ManualClock::new(datetime!(2041-05-06 07:08:09 UTC));
    let pki = LabPki::new(1, clock.shared()).expect("pki");
    assert_eq!(
        pki.root().not_before(),
        datetime!(2041-05-06 07:08:09 UTC) - ROOT_AGE - time::Duration::days(1)
    );
}
