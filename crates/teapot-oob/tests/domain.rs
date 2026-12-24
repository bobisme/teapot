//! bn-bze7 on loopback: the DNS listener over UDP and TCP, label host names
//! under `--domain` over HTTP and HTTPS, the supplied certificate and its
//! key check, the rate and store bounds, and the delegation check with an
//! injected resolver. Nothing leaves this machine: every resolver here is a
//! test's, or the server's own listener on loopback.

#![allow(clippy::assert_is_empty, reason = "tests")]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use teapot_oob::cert::{Pin, PinnedVerifier, SERVER_NAME, SuppliedError, pinned_client_config};
use teapot_oob::client_hello;
use teapot_oob::delegation::{Lookup, Resolve, SystemResolver};
use teapot_oob::dns::{self, Name};
use teapot_oob::dns_listener::DnsLimits;
use teapot_oob::limits::Bound;
use teapot_oob::server::{self, Config, DomainConfig, HttpsConfig, Limits, Server, StartError};
use teapot_oob::store::Store;
use teapot_oob::wire;
use teapot_test_support::pair::udp_tcp_pair;
use teapot_test_support::sock::{Bounded, bounded_within};

const OK_KEEP: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";

/// The second loopback address the target "lives" on.
const TARGET: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3));

const DOMAIN: &str = "oob.test";

/// A resolver that says the domain does not exist, and counts its calls.
#[derive(Default)]
struct NoSuch(AtomicU64);

impl Resolve for NoSuch {
    fn ns(&self, _: &Name, _: Instant) -> Lookup<Vec<Name>> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Lookup::NoName
    }
    fn addrs(&self, _: &Name, _: Instant) -> Lookup<Vec<IpAddr>> {
        Lookup::NoName
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    server: Option<Server>,
    a: String,
}

fn domain_config() -> DomainConfig {
    DomainConfig {
        dns: Some("127.0.0.1:0".parse().expect("addr")),
        ns: vec!["ns1.oob.test".to_owned(), "ns2.elsewhere.test".to_owned()],
        public_ip: vec!["127.0.0.1".parse().expect("ip"), "::1".parse().expect("ip")],
        ..DomainConfig::new(DOMAIN)
    }
}

fn data_dir() -> (tempfile::TempDir, PathBuf, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("oob");
    let mut store = Store::open(&data, true).expect("store");
    let a = store
        .add_client("alpha", time::OffsetDateTime::now_utc())
        .expect("alpha")
        .expose_secret()
        .to_owned();
    (dir, data, a)
}

fn config(data: &Path, limits: Limits) -> Config {
    Config {
        data: data.to_owned(),
        http: "127.0.0.1:0".parse().expect("addr"),
        api: "127.0.0.1:0".parse().expect("addr"),
        public_http: None,
        limits,
    }
}

fn fixture_with(limits: Limits, domain: &DomainConfig, resolver: Arc<dyn Resolve>) -> Fixture {
    let (dir, data, a) = data_dir();
    let server = server::start_with(&config(&data, limits), Some(domain), resolver).expect("start");
    Fixture {
        dir,
        server: Some(server),
        a,
    }
}

fn fixture() -> Fixture {
    fixture_with(
        Limits::default(),
        &domain_config(),
        Arc::new(NoSuch::default()),
    )
}

impl Fixture {
    const fn server(&self) -> &Server {
        self.server.as_ref().expect("running")
    }

    fn dns(&self) -> SocketAddr {
        self.server().dns().expect("dns")
    }

    fn api(
        &self,
        method: &str,
        target: &str,
        body: &[u8],
    ) -> (u16, Vec<u8>, Vec<(String, String)>) {
        let mut bytes = format!(
            "{method} {target} HTTP/1.1\r\nHost: oob\r\nAuthorization: Bearer {}\r\n\
             Content-Length: {}\r\n\r\n",
            self.a,
            body.len()
        )
        .into_bytes();
        bytes.extend_from_slice(body);
        let config = Arc::new(pinned_client_config(self.server().pin()).expect("config"));
        let name = rustls::pki_types::ServerName::try_from(SERVER_NAME).expect("name");
        let reply = tls_exchange(self.server().api(), config, name, &bytes, usize::MAX);
        let (head, body) = split_reply(&reply);
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .and_then(|l| l.split(' ').nth(1))
            .and_then(|s| s.parse().ok())
            .expect("status");
        let headers = lines
            .filter_map(|l| l.split_once(": "))
            .map(|(n, v)| (n.to_ascii_lowercase(), v.to_owned()))
            .collect();
        (status, body, headers)
    }

    fn mint(&self) -> wire::Minted {
        let (status, body, _) = self.api("POST", "/v1/labels", b"");
        assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
        serde_json::from_slice(&body).expect("minted")
    }

    /// The listing (bn-gg3q: its flags are [`wire::Interaction`]'s own).
    fn listed(&self) -> Vec<wire::Interaction> {
        self.list()
    }

    /// The listing once it holds `n` interactions (at most 10 s).
    fn wait_for(&self, n: usize) -> Vec<wire::Interaction> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let got = self.listed();
            if got.len() >= n || Instant::now() > deadline {
                return got;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn list(&self) -> Vec<wire::Interaction> {
        let (status, body, _) = self.api("GET", "/v1/interactions", b"");
        assert_eq!(status, 200);
        serde_json::from_slice::<wire::Page>(&body)
            .expect("page")
            .interactions
    }

    fn raw(&self, id: &str) -> (Vec<u8>, String) {
        let (status, body, headers) = self.api("GET", &format!("/v1/interactions/{id}/raw"), b"");
        assert_eq!(status, 200);
        let digest = headers
            .into_iter()
            .find(|(n, _)| n == wire::RAW_SHA256_HEADER)
            .map(|(_, v)| v)
            .expect("digest");
        (body, digest)
    }

    fn health(&self) -> wire::Health {
        let (status, body, _) = self.api("GET", "/v1/health", b"");
        assert_eq!(status, 200);
        serde_json::from_slice(&body).expect("health")
    }

    fn reached(&self, name: &str) -> u64 {
        self.health()
            .limits
            .iter()
            .find(|l| l.name == name)
            .unwrap_or_else(|| panic!("no limit {name}"))
            .reached
    }
}

/// One TLS exchange from [`TARGET`]: reads `want` bytes, or until closed.
fn tls_exchange(
    addr: SocketAddr,
    config: Arc<rustls::ClientConfig>,
    name: rustls::pki_types::ServerName<'static>,
    request: &[u8],
    want: usize,
) -> Vec<u8> {
    let conn = rustls::ClientConnection::new(config, name).expect("client");
    let sock = target_tcp(addr);
    let mut tls = rustls::StreamOwned::new(conn, sock);
    tls.write_all(request).expect("send");
    tls.flush().expect("flush");
    let mut out = Vec::new();
    let mut buf = [0_u8; 4096];
    while out.len() < want {
        match tls.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    out
}

fn split_reply(reply: &[u8]) -> (String, Vec<u8>) {
    let end = reply
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a reply head");
    (
        String::from_utf8(reply[..end].to_vec()).expect("ascii"),
        reply[end + 4..].to_vec(),
    )
}

/// A TCP socket from [`TARGET`].
fn target_tcp(to: SocketAddr) -> Bounded<TcpStream> {
    let socket =
        socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).expect("socket");
    socket
        .bind(&SocketAddr::new(TARGET, 0).into())
        .expect("bind 127.0.0.2");
    socket.connect(&to.into()).expect("connect");
    let stream: TcpStream = socket.into();
    bounded_within(stream, Duration::from_secs(10))
}

fn interact(http: SocketAddr, bytes: &[u8]) -> Vec<u8> {
    let mut stream = target_tcp(http);
    stream.write_all(bytes).expect("send");
    let mut out = Vec::new();
    let mut buf = [0_u8; 4096];
    while out.len() < OK_KEEP.len() {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    out
}

/// A query for `name` (dots between labels, case kept), id 0xbeef.
fn query(name: &str, qtype: u16) -> Vec<u8> {
    let mut out = vec![0xbe, 0xef, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        out.push(u8::try_from(label.len()).expect("label"));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&dns::CLASS_IN.to_be_bytes());
    out
}

fn udp_from(from: IpAddr) -> UdpSocket {
    let socket = UdpSocket::bind(SocketAddr::new(from, 0)).expect("bind");
    socket
        .set_read_timeout(Some(Duration::from_millis(1500)))
        .expect("timeout");
    socket
}

/// One UDP exchange from [`TARGET`]; `None` when nothing came back.
fn udp(to: SocketAddr, msg: &[u8]) -> Option<Vec<u8>> {
    udp_within(to, msg, Duration::from_millis(1500))
}

/// Waits until the server has judged all `sent` queries of `sockets`: each
/// was answered, or dropped at the limit `name`. Returns both counts.
fn settled(f: &Fixture, sockets: &[&UdpSocket], name: &str, sent: u64) -> (u64, u64) {
    // Hang guard only.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut buf = [0_u8; 512];
    let mut answered = 0;
    loop {
        for socket in sockets {
            socket
                .set_read_timeout(Some(Duration::from_millis(20)))
                .expect("timeout");
            while socket.recv(&mut buf).is_ok() {
                answered += 1;
            }
        }
        let dropped = f.reached(name);
        if answered + dropped >= sent {
            assert_eq!(answered + dropped, sent, "{answered} answered");
            return (answered, dropped);
        }
        assert!(
            Instant::now() < deadline,
            "{answered} answered, {dropped} dropped, {sent} sent"
        );
    }
}

/// A UDP message the server should drop: a short wait for no answer.
fn udp_dropped(to: SocketAddr, msg: &[u8]) -> Option<Vec<u8>> {
    udp_within(to, msg, Duration::from_millis(300))
}

fn udp_within(to: SocketAddr, msg: &[u8], wait: Duration) -> Option<Vec<u8>> {
    let socket = udp_from(TARGET);
    socket.set_read_timeout(Some(wait)).expect("timeout");
    socket.send_to(msg, to).expect("send");
    let mut buf = vec![0_u8; 65_536];
    socket.recv(&mut buf).ok().map(|n| buf[..n].to_vec())
}

/// One TCP exchange from [`TARGET`]; `None` when the server closed.
fn tcp(to: SocketAddr, msg: &[u8]) -> Option<Vec<u8>> {
    let mut stream = target_tcp(to);
    tcp_on(&mut stream, msg)
}

fn tcp_on(stream: &mut Bounded<TcpStream>, msg: &[u8]) -> Option<Vec<u8>> {
    // One query, one bound: a connection may carry many.
    stream.restart();
    let mut framed = u16::try_from(msg.len())
        .expect("len")
        .to_be_bytes()
        .to_vec();
    framed.extend_from_slice(msg);
    stream.write_all(&framed).ok()?;
    let mut len = [0_u8; 2];
    stream.read_exact(&mut len).ok()?;
    let mut reply = vec![0_u8; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut reply).ok()?;
    Some(reply)
}

const fn rcode(reply: &[u8]) -> u8 {
    reply[3] & 0x0f
}

const fn ancount(reply: &[u8]) -> u16 {
    u16::from_be_bytes([reply[6], reply[7]])
}

fn sha_hex(bytes: &[u8]) -> String {
    teapot_oob::hex(&Sha256::digest(bytes))
}

#[test]
fn a_dns_query_for_a_label_is_recorded_byte_exact_over_udp_and_tcp() {
    let f = fixture();
    let minted = f.mint();
    let label = minted.label.clone();
    assert_eq!(
        minted.urls.dns.as_deref(),
        Some(format!("{label}.oob.test").as_str())
    );
    let http = f.server().http();
    assert_eq!(
        minted.urls.host.as_deref(),
        Some(format!("http://{label}.oob.test:{}/", http.port()).as_str())
    );
    // Resolvers vary the case (0x20): matched without it, kept as received.
    let name = format!("{}.OOB.Test", label.to_ascii_uppercase());
    let sent = query(&name, dns::rtype::A);
    let reply = udp(f.dns(), &sent).expect("an answer");
    assert_eq!(rcode(&reply), 0);
    assert_eq!(ancount(&reply), 1);
    assert_eq!(&reply[reply.len() - 4..], &[127, 0, 0, 1]);
    assert_eq!(&reply[12..sent.len()], &sent[12..], "the question as sent");

    let sent_tcp = query(&format!("{label}.oob.test"), dns::rtype::AAAA);
    let reply = tcp(f.dns(), &sent_tcp).expect("an answer");
    assert_eq!(ancount(&reply), 1);
    assert_eq!(
        &reply[reply.len() - 16..],
        &"::1".parse::<std::net::Ipv6Addr>().expect("ip").octets()
    );

    let got = f.list();
    assert_eq!(got.len(), 2, "{got:?}");
    let (u, t) = (&got[0], &got[1]);
    for (i, raw, transport, qtype, shown) in [
        (u, &sent, "udp", dns::rtype::A, name.as_str()),
        (
            t,
            &sent_tcp,
            "tcp",
            dns::rtype::AAAA,
            &*format!("{label}.oob.test"),
        ),
    ] {
        assert_eq!(i.label, label);
        assert_eq!(i.protocol, "dns");
        assert!(i.source.starts_with("127.0.0.2:"), "{}", i.source);
        assert_eq!(i.local, f.dns().to_string());
        let q = i.dns.as_ref().expect("question");
        assert_eq!(q.name, shown);
        assert_eq!(q.qtype, qtype);
        assert_eq!(q.qclass, dns::CLASS_IN);
        assert_eq!(q.transport, transport);
        assert_eq!(i.method, "");
        assert_eq!(i.raw_len, raw.len() as u64);
        assert_eq!(i.raw_sha256, sha_hex(raw));
        let (bytes, digest) = f.raw(&i.id);
        assert_eq!(&bytes, raw, "byte-exact");
        assert_eq!(digest, sha_hex(raw));
    }
    assert_eq!(u.dns.as_ref().expect("q").type_name, "A");
    assert_eq!(t.dns.as_ref().expect("q").type_name, "AAAA");

    // bn-1at0, review th-3ducdw: only a TCP source is verified. HTTP is TCP
    // too. The field is always in the listing.
    let get = format!("GET /{label}/ HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(interact(http, get.as_bytes()), OK_KEEP);
    let listed = f.wait_for(3);
    let verified: Vec<_> = listed
        .iter()
        .map(|l| (l.protocol.as_str(), l.source_verified))
        .collect();
    assert_eq!(
        verified,
        [
            ("dns", Some(false)),
            ("dns", Some(true)),
            ("http", Some(true))
        ]
    );
    let (_, body, _) = f.api("GET", "/v1/interactions", b"");
    let page: serde_json::Value = serde_json::from_slice(&body).expect("json");
    let flags: Vec<_> = page["interactions"]
        .as_array()
        .expect("list")
        .iter()
        .map(|i| i["source_verified"].as_bool())
        .collect();
    assert_eq!(flags, [Some(false), Some(true), Some(true)]);
}

#[test]
fn unknown_labels_are_unmatched_and_other_names_refused() {
    let f = fixture();
    let _ = f.mint();
    let before = f.health();
    let stray = teapot_oob::label::Label::random().expect("random");
    for name in [
        format!("{stray}.oob.test"),
        "www.oob.test".to_owned(),
        DOMAIN.to_owned(),
    ] {
        let reply = udp(f.dns(), &query(&name, dns::rtype::A)).expect("an answer");
        assert_eq!(rcode(&reply), 0, "{name}");
    }
    assert!(f.list().is_empty(), "nothing recorded for any client");
    // bn-1at0, review th-3ducdw: a UDP source is unverified, so these are
    // counted only; none takes a row of the unmatched table.
    let health = f.health();
    assert_eq!(health.unmatched.requests, before.unmatched.requests + 3);
    assert_eq!(health.unmatched.unverified, before.unmatched.unverified + 3);
    assert_eq!(health.unmatched.sources, 0);
    // Over TCP the source is verified and kept.
    let reply = tcp(f.dns(), &query("www.oob.test", dns::rtype::A)).expect("an answer");
    assert_eq!(rcode(&reply), 0);
    let health = f.health();
    assert_eq!(health.unmatched.requests, before.unmatched.requests + 4);
    assert_eq!(health.unmatched.unverified, before.unmatched.unverified + 3);
    assert_eq!(health.unmatched.sources, 1);
    // Out of the zone: REFUSED, no records, no longer than the query.
    for name in ["example.com", "test", "xoob.test", "oob.test.evil"] {
        let sent = query(name, dns::rtype::A);
        let reply = udp(f.dns(), &sent).expect("an answer");
        assert_eq!(rcode(&reply), dns::rcode::REFUSED, "{name}");
        assert_eq!(ancount(&reply), 0);
        assert_eq!(reply.len(), sent.len());
        assert_eq!(reply[2] & 0x04, 0, "not authoritative");
    }
    let dns = f.health().dns.expect("dns");
    assert_eq!(dns.queries.refused, 4);
    assert_eq!(dns.queries.answered, 4);
    assert_eq!(f.health().unmatched.requests, before.unmatched.requests + 4);
}

/// Review th-3ducdw: forged UDP sources cannot fill the unmatched table.
/// Unmatched queries from many UDP sources (loopback addresses stand in for
/// forged ones) leave no row, and a genuine TCP source after them is still
/// kept, with its first bytes.
#[test]
fn udp_sources_cannot_take_the_unmatched_table() {
    let f = fixture();
    let forged: Vec<IpAddr> = (10..42)
        .map(|i| IpAddr::V4(Ipv4Addr::new(127, 0, 1, i)))
        .collect();
    for &from in &forged {
        let socket = udp_from(from);
        socket
            .send_to(&query("www.oob.test", dns::rtype::A), f.dns())
            .expect("send");
        let mut buf = [0_u8; 512];
        socket.recv(&mut buf).expect("an answer");
    }
    let health = f.health();
    assert_eq!(health.unmatched.unverified, 32);
    assert_eq!(health.unmatched.sources, 0, "no row for a UDP source");
    let get = b"GET /nothing HTTP/1.1\r\nHost: www.oob.test\r\n\r\n";
    assert_eq!(interact(f.server().http(), get), OK_KEEP);
    let health = f.health();
    assert_eq!(health.unmatched.sources, 1, "the TCP source is kept");
    assert_eq!(health.unmatched.requests, 33);
}

#[test]
fn the_apex_answers_ns_and_soa_and_a_udp_reply_is_at_most_twice_the_query() {
    let f = fixture();
    let label = f.mint().label;
    // Two NS records pass twice the 26-byte query: UDP says TC, TCP answers.
    let sent = query(DOMAIN, dns::rtype::NS);
    let reply = udp(f.dns(), &sent).expect("ns");
    assert_ne!(reply[2] & 0x02, 0, "TC");
    assert_eq!(reply.len(), sent.len(), "the question alone");
    // Cut at twice the query, not at 512 bytes: counted as that (bn-3fzd).
    assert_eq!(
        (
            f.reached("dns-udp-reply-ratio"),
            f.reached("dns-udp-reply-bytes")
        ),
        (1, 0)
    );
    let reply = tcp(f.dns(), &sent).expect("ns over tcp");
    let ns = dns::parse_response(
        &reply,
        0xbeef,
        &Name::host(DOMAIN).expect("n"),
        dns::rtype::NS,
    )
    .expect("parse");
    assert_eq!(
        ns.records,
        vec![
            dns::Record::Ns(Name::host("ns1.oob.test").expect("n")),
            dns::Record::Ns(Name::host("ns2.elsewhere.test").expect("n")),
        ]
    );
    let long = format!(
        "{}.{}.{}.{label}.oob.test",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63)
    );
    for name in [
        DOMAIN,
        &format!("{label}.oob.test"),
        &long,
        "x.oob.test",
        "example.com",
    ] {
        for qtype in [
            dns::rtype::A,
            dns::rtype::AAAA,
            dns::rtype::NS,
            dns::rtype::SOA,
            dns::rtype::ANY,
            dns::rtype::TXT,
        ] {
            let sent = query(name, qtype);
            let reply = udp(f.dns(), &sent).expect("an answer");
            assert!(reply.len() <= 2 * sent.len(), "{name} {qtype}");
            assert!(reply.len() <= dns::MAX_UDP_ANSWER, "{name} {qtype}");
        }
    }
    drop(f);

    // A zone near the bound: nine AAAA answers (252 bytes of records) for
    // a long name pass 512 bytes, so UDP gets the question alone with TC,
    // and TCP gets every record.
    let long_domain = format!("{}.{}.test", "d".repeat(60), "e".repeat(60));
    let domain = DomainConfig {
        public_ip: (1..=9_u16)
            .map(|i| IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i)))
            .collect(),
        ns: vec![format!("ns1.{long_domain}")],
        ..DomainConfig {
            dns: Some("127.0.0.1:0".parse().expect("addr")),
            ..DomainConfig::new(&long_domain)
        }
    };
    let f = fixture_with(Limits::default(), &domain, Arc::new(NoSuch::default()));
    let label = f.mint().label;
    // 255 octets, the most a name holds: a 271-byte query.
    let name = format!(
        "{}.{}.{label}.{long_domain}",
        "f".repeat(60),
        "g".repeat(38)
    );
    let sent = query(&name, dns::rtype::AAAA);
    let reply = udp(f.dns(), &sent).expect("an answer");
    assert!(reply.len() <= dns::MAX_UDP_ANSWER, "{}", reply.len());
    assert_eq!(reply.len(), sent.len(), "the question alone");
    assert_ne!(reply[2] & 0x02, 0, "TC");
    assert_eq!(ancount(&reply), 0);
    let full = tcp(f.dns(), &sent).expect("over tcp");
    assert_eq!(ancount(&full), 9);
    assert!(full.len() > dns::MAX_UDP_ANSWER);
    assert!(full.len() <= sent.len() + dns::ANSWER_EXTRA);
    assert_eq!(f.health().dns.expect("dns").queries.truncated, 1);
    // Cut at 512 bytes, not at twice the query (bn-3fzd).
    assert_eq!(
        (
            f.reached("dns-udp-reply-bytes"),
            f.reached("dns-udp-reply-ratio")
        ),
        (1, 0)
    );
}

/// `x.oob.test` and the apex: the shortest names that get records.
fn shortest_queries() -> Vec<(&'static str, Vec<u8>, u16)> {
    let mut root = query("x", dns::rtype::A);
    root.truncate(12);
    root.extend_from_slice(&[0, 0, 1, 0, 1]);
    let mut notimp = query("x.oob.test", dns::rtype::A);
    notimp[2] |= 0x10;
    let mut formerr = query("x.oob.test", dns::rtype::A);
    formerr.truncate(12);
    vec![
        ("A", query("x.oob.test", dns::rtype::A), dns::rtype::A),
        (
            "AAAA",
            query("x.oob.test", dns::rtype::AAAA),
            dns::rtype::AAAA,
        ),
        ("NS", query(DOMAIN, dns::rtype::NS), dns::rtype::NS),
        ("SOA", query(DOMAIN, dns::rtype::SOA), dns::rtype::SOA),
        (
            "empty",
            query("x.oob.test", dns::rtype::TXT),
            dns::rtype::TXT,
        ),
        ("REFUSED", root, dns::rtype::A),
        ("NOTIMP", notimp, 0),
        ("FORMERR", formerr, 0),
    ]
}

#[test]
fn the_largest_record_sets_get_tc_over_udp_and_every_record_over_tcp() {
    // The largest sets the configuration bound allows: 16 A (256 bytes),
    // 9 AAAA (252) and NS records of 252 bytes.
    let ns: Vec<String> = ["a", "b", "c"]
        .iter()
        .map(|c| format!("{}.example", c.repeat(50)))
        .chain(["ns1.oob.test".to_owned(), "ns2.oob.test".to_owned()])
        .collect();
    let v4 = (1..=16_u8).map(|i| IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)));
    let v6 =
        (1..=9_u16).map(|i| IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i)));
    let domain = DomainConfig {
        ns,
        public_ip: v4.chain(v6).collect(),
        ..domain_config()
    };
    let f = fixture_with(Limits::default(), &domain, Arc::new(NoSuch::default()));
    let want: &[(&str, u16)] = &[
        ("A", 16),
        ("AAAA", 9),
        ("NS", 5),
        ("SOA", 1),
        ("empty", 0),
        ("REFUSED", 0),
        ("NOTIMP", 0),
        ("FORMERR", 0),
    ];
    for ((what, sent, qtype), (_, records)) in shortest_queries().into_iter().zip(want) {
        let reply = udp(f.dns(), &sent).expect("an answer");
        assert!(
            reply.len() <= 2 * sent.len(),
            "{what}: {} > 2 x {}",
            reply.len(),
            sent.len()
        );
        assert!(reply.len() <= dns::MAX_UDP_ANSWER);
        assert_eq!(&reply[..2], &sent[..2], "{what}: the id");
        if *records > 0 {
            assert_ne!(reply[2] & 0x02, 0, "{what}: TC");
            assert_eq!(ancount(&reply), 0, "{what}");
            assert_eq!(reply.len(), sent.len(), "{what}: the question alone");
        }
        let full = tcp(f.dns(), &sent).expect("over tcp");
        assert_eq!(reply[3] & 0x0f, full[3] & 0x0f, "{what}: the same code");
        assert_eq!(full[2] & 0x02, 0, "{what}: never TC over TCP");
        assert_eq!(ancount(&full), *records, "{what}: every record over TCP");
        if matches!(qtype, dns::rtype::A | dns::rtype::AAAA | dns::rtype::NS) && *records > 0 {
            let name = if qtype == dns::rtype::NS {
                DOMAIN
            } else {
                "x.oob.test"
            };
            let got = dns::parse_response(&full, 0xbeef, &Name::host(name).expect("n"), qtype)
                .expect("parse");
            assert_eq!(got.records.len(), usize::from(*records), "{what}");
        }
    }
    drop(f);

    // One address each: a single A or AAAA answer to the shortest name
    // fits twice the query, so UDP gets it whole.
    let f = fixture();
    for qtype in [dns::rtype::A, dns::rtype::AAAA] {
        let sent = query("x.oob.test", qtype);
        let reply = udp(f.dns(), &sent).expect("an answer");
        assert_eq!(reply[2] & 0x02, 0, "{qtype}: whole");
        assert_eq!(ancount(&reply), 1, "{qtype}");
        assert!(reply.len() <= 2 * sent.len());
    }
}

#[test]
fn malformed_queries_never_stop_the_server() {
    let f = fixture();
    let label = f.mint().label;
    let good = query(&format!("{label}.oob.test"), dns::rtype::A);
    // Truncated: dropped or FORMERR, never a panic.
    for cut in [0, 5, 11] {
        assert_eq!(udp_dropped(f.dns(), &good[..cut]), None, "{cut}");
    }
    for cut in [12, 13, good.len() - 3] {
        let reply = udp(f.dns(), &good[..cut]).expect("formerr");
        assert_eq!(rcode(&reply), dns::rcode::FORMERR, "{cut}");
        assert_eq!(reply.len(), 12);
    }
    // A compression loop, a forward pointer, a pointer into the header.
    for name in [[0xc0, 12], [0xc0, 40], [0xc0, 2]] {
        let mut m = good[..12].to_vec();
        m.extend_from_slice(&name);
        m.extend_from_slice(&[0, 1, 0, 1]);
        let reply = udp(f.dns(), &m).expect("formerr");
        assert_eq!(rcode(&reply), dns::rcode::FORMERR);
    }
    // Many questions.
    let mut many = good.clone();
    many[5] = 50;
    for _ in 0..49 {
        many.extend_from_slice(&good[12..]);
    }
    many.truncate(dns::MAX_QUERY);
    let reply = udp(f.dns(), &many).expect("formerr");
    assert_eq!(rcode(&reply), dns::rcode::FORMERR);
    assert_eq!(reply.len(), 12);
    // Oversized: dropped unread, over UDP and over TCP.
    let mut big = good.clone();
    big.resize(600, 0);
    assert_eq!(udp_dropped(f.dns(), &big), None);
    assert_eq!(tcp(f.dns(), &big), None);
    // A response: never answered.
    let mut response = good.clone();
    response[2] |= 0x80;
    assert_eq!(udp_dropped(f.dns(), &response), None);
    // Random bytes, from another source: 200 of them pass the per-source
    // rate bound, which is right, and would drop the good query below.
    let mut seed = 7_u64;
    for _ in 0..200 {
        let len = usize::from(seed.to_be_bytes()[0]) + 1;
        let msg: Vec<u8> = (0..len)
            .map(|_| {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                seed.to_be_bytes()[0]
            })
            .collect();
        let socket = udp_from(OTHER);
        socket.send_to(&msg, f.dns()).expect("send");
    }
    // Still answering, and the good query is recorded.
    let reply = udp(f.dns(), &good).expect("an answer");
    assert_eq!(rcode(&reply), 0);
    let reply = tcp(f.dns(), &good).expect("an answer over tcp");
    assert_eq!(rcode(&reply), 0);
    assert_eq!(f.list().len(), 2);
    let health = f.health();
    let dns = health.dns.expect("dns");
    assert!(dns.queries.malformed >= 12, "{:?}", dns.queries);
    assert!(f.reached("dns-query-bytes") >= 2);
}

#[test]
fn the_rate_bounds_drop_and_count() {
    let domain = DomainConfig {
        dns_limits: DnsLimits {
            per_source: 5,
            ..DnsLimits::default()
        },
        ..domain_config()
    };
    let f = fixture_with(Limits::default(), &domain, Arc::new(NoSuch::default()));
    let socket = udp_from(TARGET);
    let msg = query("example.com", dns::rtype::A);
    for _ in 0..20 {
        socket.send_to(&msg, f.dns()).expect("send");
    }
    let mut buf = [0_u8; 512];
    // 5 a second: the 20 sent at once cannot all pass.
    let (answered, dropped) = settled(&f, &[&socket], "dns-per-source", 20);
    assert!(
        answered >= 5 && dropped > 0,
        "{answered} answered, {dropped} dropped"
    );
    // Another source has its own count.
    let other = udp_from(OTHER);
    other.send_to(&msg, f.dns()).expect("send");
    assert!(other.recv(&mut buf).is_ok());
    drop(f);

    let domain = DomainConfig {
        dns_limits: DnsLimits {
            global: 6,
            ..DnsLimits::default()
        },
        ..domain_config()
    };
    let f = fixture_with(Limits::default(), &domain, Arc::new(NoSuch::default()));
    let (a, b) = (udp_from(TARGET), udp_from(OTHER));
    for _ in 0..10 {
        a.send_to(&msg, f.dns()).expect("send");
        b.send_to(&msg, f.dns()).expect("send");
    }
    let (_, global) = settled(&f, &[&a, &b], "dns-global", 20);
    assert!(global > 0, "{global}");
    assert_eq!(f.reached("dns-per-source"), 0);
    // Over TCP, a query past the bound closes the connection.
    let mut stream = target_tcp(f.dns());
    let mut closed = false;
    for _ in 0..20 {
        if tcp_on(&mut stream, &msg).is_none() {
            closed = true;
            break;
        }
    }
    assert!(closed, "the global bound closes TCP too");
}

#[test]
fn the_store_cap_refuses_dns_records_and_never_evicts() {
    // Room for one label (26 bytes and 128 of overhead) and no interaction.
    let limits = Limits {
        store_bytes: 200,
        ..Limits::default()
    };
    let f = fixture_with(limits, &domain_config(), Arc::new(NoSuch::default()));
    let label = f.mint().label;
    let reply = udp(f.dns(), &query(&format!("{label}.oob.test"), dns::rtype::A)).expect("answer");
    assert_eq!(rcode(&reply), 0, "answered even when not stored");
    assert!(f.list().is_empty());
    assert_eq!(f.reached("store-bytes"), 1);
    let health = f.health();
    assert!(health.store.bytes <= health.store.cap);
    assert_eq!(health.store.labels, 1, "the label is kept");
    assert_eq!(
        health.unmatched.requests, 0,
        "refused as a record, not unmatched"
    );
}

#[test]
fn the_host_label_matches_over_http_in_any_case_and_wins_over_the_path() {
    let f = fixture();
    let a = f.mint().label;
    let b = f.mint().label;
    let http = f.server().http();
    let upper = a.to_ascii_uppercase();
    let sent = format!(
        "GET /x HTTP/1.1\r\nHost: {upper}.OOB.TEST:{}\r\n\r\n",
        http.port()
    );
    assert_eq!(interact(http, sent.as_bytes()), OK_KEEP);
    // Both carry a label and they differ: the Host's wins, noted.
    let both = format!("GET /{b}/ HTTP/1.1\r\nHost: {a}.oob.test\r\n\r\n");
    assert_eq!(interact(http, both.as_bytes()), OK_KEEP);
    // The same label in both: no note.
    let same = format!("GET /{a}/ HTTP/1.1\r\nHost: {a}.oob.test\r\n\r\n");
    assert_eq!(interact(http, same.as_bytes()), OK_KEEP);
    // A Host under the domain that is no label: the path still matches.
    let www = format!("GET /{b}/ HTTP/1.1\r\nHost: www.oob.test\r\n\r\n");
    assert_eq!(interact(http, www.as_bytes()), OK_KEEP);
    // A Host label never minted: unmatched, even with a known path label.
    let stray = teapot_oob::label::Label::random().expect("random");
    let unknown = format!("GET /{b}/ HTTP/1.1\r\nHost: {stray}.oob.test\r\n\r\n");
    let before = f.health().unmatched.requests;
    assert_eq!(interact(http, unknown.as_bytes()), OK_KEEP);

    let got = f.list();
    assert_eq!(got.len(), 4, "{got:?}");
    assert_eq!(
        (got[0].label.as_str(), got[0].note.as_deref()),
        (a.as_str(), None)
    );
    assert_eq!(got[0].protocol, "http");
    assert_eq!(got[1].label, a);
    let note = got[1].note.as_deref().expect("a note");
    assert!(note.contains(&b) && note.contains("Host label"), "{note}");
    assert_eq!(
        (got[2].label.as_str(), got[2].note.as_deref()),
        (a.as_str(), None)
    );
    assert_eq!(
        (got[3].label.as_str(), got[3].note.as_deref()),
        (b.as_str(), None)
    );
    assert_eq!(f.health().unmatched.requests, before + 1);
}

/// A test certificate for `*.oob.test` and its key, written as PEM files;
/// the key with `mode`.
fn test_cert(dir: &Path, mode: u32) -> (PathBuf, PathBuf, Pin) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
    let params = rcgen::CertificateParams::new(vec!["*.oob.test".to_owned(), DOMAIN.to_owned()])
        .expect("params");
    let cert = params.self_signed(&key).expect("cert");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.pem()).expect("cert");
    std::fs::write(&key_path, key.serialize_pem()).expect("key");
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(mode)).expect("mode");
    (cert_path, key_path, Pin::of(cert.der()))
}

#[test]
fn https_with_a_supplied_certificate_records_the_sni() {
    let certs = tempfile::tempdir().expect("tempdir");
    let (cert, key, pin) = test_cert(certs.path(), 0o600);
    let domain = DomainConfig {
        https: Some(HttpsConfig {
            addr: "127.0.0.1:0".parse().expect("addr"),
            cert,
            key,
        }),
        ..domain_config()
    };
    let f = fixture_with(Limits::default(), &domain, Arc::new(NoSuch::default()));
    let minted = f.mint();
    let label = minted.label;
    let https = f.server().https().expect("https");
    assert_eq!(
        minted.urls.https.as_deref(),
        Some(format!("https://{label}.oob.test:{}/", https.port()).as_str())
    );
    let sni = format!("{label}.oob.test");
    let config = Arc::new(pinned_client_config(pin).expect("config"));
    let name = rustls::pki_types::ServerName::try_from(sni.clone()).expect("name");
    let upper = label.to_ascii_uppercase();
    let sent = format!("GET /hook HTTP/1.1\r\nHost: {upper}.Oob.Test\r\n\r\n");
    let reply = tls_exchange(https, config, name, sent.as_bytes(), OK_KEEP.len());
    assert_eq!(reply, OK_KEEP);
    let got = f.list();
    assert_eq!(got.len(), 1, "{got:?}");
    let i = &got[0];
    assert_eq!(i.label, label);
    assert_eq!(i.protocol, "https");
    assert_eq!(i.sni.as_deref(), Some(sni.as_str()));
    assert_eq!(i.local, https.to_string());
    assert_eq!(
        f.raw(&i.id).0,
        sent.as_bytes(),
        "the decrypted request, byte-exact"
    );
    // The path label matches over HTTPS too, with no SNI at all.
    let config = Arc::new(pinned_client_config(pin).expect("config"));
    let ip = rustls::pki_types::ServerName::IpAddress(rustls::pki_types::IpAddr::from(
        Ipv4Addr::LOCALHOST,
    ));
    let sent = format!("GET /{label}/ HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(
        tls_exchange(https, config, ip, sent.as_bytes(), OK_KEEP.len()),
        OK_KEEP
    );
    let got = f.list();
    assert_eq!(got.len(), 2);
    assert_eq!(got[1].sni, None);
    let health = f.health();
    assert!(
        health
            .listeners
            .iter()
            .any(|l| l.role == "https" && l.addr == https.to_string())
    );
}

/// A fixture with `--https` on loopback and the pin of its certificate.
fn https_fixture(limits: Limits) -> (Fixture, Pin, SocketAddr) {
    let certs = tempfile::tempdir().expect("tempdir");
    let (cert, key, pin) = test_cert(certs.path(), 0o600);
    let domain = DomainConfig {
        https: Some(HttpsConfig {
            addr: "127.0.0.1:0".parse().expect("addr"),
            cert,
            key,
        }),
        ..domain_config()
    };
    let f = fixture_with(limits, &domain, Arc::new(NoSuch::default()));
    let https = f.server().https().expect("https");
    (f, pin, https)
}

/// The key exchange group a client from [`TARGET`] with only `groups` agrees
/// on with the TLS listener at `addr`, whose certificate has `pin`.
fn key_exchange(
    addr: SocketAddr,
    pin: Pin,
    sni: &str,
    groups: &[rustls::NamedGroup],
) -> Option<rustls::NamedGroup> {
    let mut provider = (*teapot_tls::provider()).clone();
    provider.kx_groups = groups
        .iter()
        .map(|name| {
            let all = teapot_tls::provider();
            let found = all.kx_groups.iter().find(|g| g.name() == *name);
            *found.expect("a group the provider has")
        })
        .collect();
    let provider = Arc::new(provider);
    let verifier = Arc::new(PinnedVerifier::new(pin, &provider));
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let mut conn =
        rustls::ClientConnection::new(Arc::new(config), server_name(sni)).expect("client");
    let mut sock = target_tcp(addr);
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).expect("handshake");
    }
    conn.negotiated_key_exchange_group()
        .map(rustls::crypto::SupportedKxGroup::name)
}

/// bn-3mmjy: the HTTPS listener, which reads the hello itself before rustls
/// does, and the API both take the post-quantum group; a client without it is
/// still served, one whose first hello has no share for the server's choice
/// (P-384) after a `HelloRetryRequest`.
#[test]
fn https_and_the_api_agree_on_the_strongest_group_of_the_client() {
    use rustls::NamedGroup::{X25519, X25519MLKEM768, secp256r1, secp384r1};
    let (f, pin, https) = https_fixture(Limits::default());
    let api = (f.server().api(), f.server().pin(), SERVER_NAME);
    for (groups, agreed) in [
        (vec![X25519MLKEM768, X25519], X25519MLKEM768),
        (vec![X25519], X25519),
        (vec![secp256r1], secp256r1),
        (vec![X25519, secp384r1], secp384r1),
    ] {
        for (addr, pin, sni) in [(https, pin, "www.oob.test"), api] {
            assert_eq!(
                key_exchange(addr, pin, sni, &groups),
                Some(agreed),
                "{sni}: a client with {groups:?}"
            );
        }
    }
}

/// A client that validates the certificate against no root at all, so it
/// refuses every one, as a target refuses a certificate it does not trust.
fn refusing_client() -> Arc<rustls::ClientConfig> {
    let provider = teapot_tls::provider();
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
    )
}

fn server_name(sni: &str) -> rustls::pki_types::ServerName<'static> {
    rustls::pki_types::ServerName::try_from(sni.to_owned()).expect("name")
}

/// A handshake from [`TARGET`] with `sni`, which the client ends by
/// refusing the certificate: no request is sent.
fn refused_handshake(https: SocketAddr, sni: &str) {
    let mut conn =
        rustls::ClientConnection::new(refusing_client(), server_name(sni)).expect("client");
    let mut sock = target_tcp(https);
    let err = loop {
        match conn.complete_io(&mut sock) {
            Ok(_) if !conn.is_handshaking() => panic!("the certificate was accepted"),
            Ok(_) => {}
            Err(e) => break e,
        }
    };
    assert!(
        err.to_string().contains("certificate"),
        "refused for another reason: {err}"
    );
}

/// Reads `sock` until the server closes it; panics past `within`.
fn closed_within(sock: &Bounded<TcpStream>, within: Duration) -> Duration {
    let started = Instant::now();
    // The bound of this wait, on a second handle of the same socket.
    let mut sock = bounded_within(TcpStream::try_clone(sock).expect("clone"), within);
    let mut buf = [0_u8; 4096];
    loop {
        match sock.read(&mut buf) {
            Ok(0) => return started.elapsed(),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                return started.elapsed();
            }
            Err(e) => panic!("not closed within {within:?}: {e}"),
        }
    }
}

/// A handshake from [`TARGET`] that succeeds, then a close with no request.
fn closed_after_handshake(https: SocketAddr, pin: Pin, sni: &str) {
    let config = Arc::new(pinned_client_config(pin).expect("config"));
    let mut conn = rustls::ClientConnection::new(config, server_name(sni)).expect("client");
    let mut sock = target_tcp(https);
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).expect("handshake");
    }
    sock.shutdown(std::net::Shutdown::Write).expect("shutdown");
    closed_within(&sock, Duration::from_secs(10));
}

/// bn-qmt1: a target that opens `https://<label>.<domain>/` and refuses the
/// certificate sends no request, but its SNI proves the callback: one row,
/// flagged `no_request`, charged like any other. A connection that sends a
/// request is recorded by its request alone; an SNI that is no minted
/// label under the domain leaves nothing, not even an unmatched count.
#[test]
fn a_handshake_with_a_label_sni_and_no_request_is_one_row() {
    let (f, pin, https) = https_fixture(Limits::default());
    let label = f.mint().label;
    let closer = f.mint().label;
    let requester = f.mint().label;
    let first = if label.starts_with('a') { "b" } else { "a" };
    let never = format!("{first}{}", &label[1..]);
    for name in [
        format!("{never}.oob.test"),
        "www.oob.test".to_owned(),
        "oob.test".to_owned(),
        format!("{label}.elsewhere.test"),
        format!("x.{label}.oob.test"),
    ] {
        refused_handshake(https, &name);
    }
    let sni = format!("{label}.oob.test");
    let before = time::OffsetDateTime::now_utc();
    refused_handshake(https, &sni);
    let got = f.wait_for(1);
    assert_eq!(got.len(), 1, "{got:?}");
    let i = &got[0];
    assert!(i.no_request);
    assert!(!i.request_unmatched);
    assert_eq!(i.label, label);
    assert_eq!(i.protocol, "https");
    assert_eq!(i.sni.as_deref(), Some(sni.as_str()));
    assert_eq!(i.source.parse::<SocketAddr>().expect("source").ip(), TARGET);
    assert_eq!(i.local, https.to_string());
    let at = time::OffsetDateTime::parse(
        &i.received_at,
        &time::format_description::well_known::Rfc3339,
    )
    .expect("time");
    assert!(at >= before - Duration::from_millis(1), "{at} {before}");
    assert_eq!(
        (
            i.method.as_str(),
            i.target.as_str(),
            i.head.as_str(),
            i.body.as_str()
        ),
        ("", "", "", "")
    );
    assert_eq!(
        (i.host.as_deref(), i.dns.as_ref(), i.note.as_deref()),
        (None, None, None)
    );
    assert_eq!(i.raw_len, 0);
    assert_eq!(f.raw(&i.id), (Vec::new(), sha_hex(b"")));
    assert_eq!(
        f.health().unmatched.requests,
        0,
        "a handshake is no request"
    );

    // The handshake succeeds, and the client closes with no request.
    closed_after_handshake(https, pin, &format!("{closer}.oob.test"));
    let got = f.wait_for(2);
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(got[1].no_request);
    assert_eq!(got[1].label, closer);

    // A request follows the handshake: its row alone, no handshake row.
    let sni = format!("{requester}.oob.test");
    let config = Arc::new(pinned_client_config(pin).expect("config"));
    let sent = format!("GET /x HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n");
    let reply = tls_exchange(
        https,
        config,
        server_name(&sni),
        sent.as_bytes(),
        usize::MAX,
    );
    assert!(reply.starts_with(b"HTTP/1.1 200 OK"), "{reply:?}");
    // The connection is over (the server closed it); give its end time to
    // write a row it must not write.
    std::thread::sleep(Duration::from_millis(300));
    let got = f.listed();
    assert_eq!(got.len(), 3, "{got:?}");
    assert!(!got[2].no_request);
    assert_eq!(got[2].label, requester);
    assert_eq!(got[2].target, "/x");
    assert_eq!(f.raw(&got[2].id).0, sent.as_bytes());

    // The flags are on the wire only when set.
    let (_, body, _) = f.api("GET", "/v1/interactions", b"");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    let flags: Vec<_> = json["interactions"]
        .as_array()
        .expect("array")
        .iter()
        .map(|i| i.get("no_request").cloned())
        .collect();
    assert_eq!(
        flags,
        [
            Some(serde_json::Value::Bool(true)),
            Some(serde_json::Value::Bool(true)),
            None
        ]
    );
}

/// bn-qmt1: handshake rows pass the per-label bound as every row does.
#[test]
fn handshake_rows_are_bounded_per_label() {
    let limits = Limits {
        per_label: 1,
        ..Limits::default()
    };
    let (f, _, https) = https_fixture(limits);
    let label = f.mint().label;
    let sni = format!("{label}.oob.test");
    refused_handshake(https, &sni);
    assert_eq!(f.wait_for(1).len(), 1);
    refused_handshake(https, &sni);
    let deadline = Instant::now() + Duration::from_secs(10);
    while f.reached("per-label") == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(f.reached("per-label"), 1);
    assert_eq!(f.listed().len(), 1);
}

/// bn-gg3q (bn-qmt1's open question; the lead's call: keep the SNI's
/// proof): a request whose `Host` carries no known label, after a handshake
/// whose SNI carried a minted label, is counted unmatched as before, and
/// the connection writes one handshake row under the SNI's label, flagged
/// `request_unmatched`, with that request's `Host`. Both kinds of unknown
/// `Host`: one outside the domain, and a label never minted under it.
#[test]
fn a_request_with_no_known_label_after_a_labelled_sni_keeps_the_sni() {
    let (f, pin, https) = https_fixture(Limits::default());
    let label = f.mint().label;
    let sni = format!("{label}.oob.test");
    let never = "abcdefghijklmnopqrstuvwxyz";
    assert_ne!(label, never);
    let hosts = ["elsewhere.test".to_owned(), format!("{never}.oob.test")];
    for (n, host) in hosts.iter().enumerate() {
        let config = Arc::new(pinned_client_config(pin).expect("config"));
        let sent = format!("GET /x HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let reply = tls_exchange(
            https,
            config,
            server_name(&sni),
            sent.as_bytes(),
            usize::MAX,
        );
        assert!(reply.starts_with(b"HTTP/1.1 200 OK"), "{reply:?}");
        let got = f.wait_for(n + 1);
        assert_eq!(got.len(), n + 1, "{host}: {got:?}");
        let i = &got[n];
        assert_eq!(i.label, label, "{host}");
        assert_eq!(i.protocol, "https");
        assert_eq!(i.sni.as_deref(), Some(sni.as_str()));
        assert!(i.request_unmatched, "{host}");
        assert!(!i.no_request, "{host}");
        assert_eq!(i.source_verified, Some(true));
        assert!(i.cut.is_empty(), "{:?}", i.cut);
        assert_eq!(i.host.as_deref(), Some(host.as_str()));
        assert!(
            i.note
                .as_deref()
                .is_some_and(|n| n.contains("counted unmatched")),
            "{:?}",
            i.note
        );
        assert_eq!(
            (
                i.method.as_str(),
                i.target.as_str(),
                i.head.as_str(),
                i.body.as_str()
            ),
            ("", "", "", "")
        );
        assert_eq!(f.raw(&i.id), (Vec::new(), sha_hex(b"")));
        // The request is still the operator's unmatched one.
        assert_eq!(f.health().unmatched.requests, n as u64 + 1);
    }
    let (_, body, _) = f.api("GET", "/v1/interactions", b"");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert!(
        json["interactions"]
            .as_array()
            .expect("array")
            .iter()
            .all(|i| i["request_unmatched"] == serde_json::Value::Bool(true)
                && i.get("no_request").is_none())
    );
}

/// bn-gg3q, review th-3hyrce: an unmatched `Host` of 11,000 bytes of 0xFF
/// after a labelled SNI fits the head limit. Its listed text goes through
/// `wire::escaped` (four bytes for each), cut at `wire::MAX_HOST_TEXT` and
/// named in `cut`, so the row stays within every client bound.
#[test]
fn an_unmatched_host_of_invalid_bytes_is_listed_cut_within_its_bound() {
    let (f, pin, https) = https_fixture(Limits::default());
    let label = f.mint().label;
    let sni = format!("{label}.oob.test");
    let mut sent = b"GET /x HTTP/1.1\r\nHost: ".to_vec();
    sent.extend(std::iter::repeat_n(0xff_u8, 11_000));
    sent.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
    assert!(sent.len() <= wire::MAX_HEAD);
    let config = Arc::new(pinned_client_config(pin).expect("config"));
    let reply = tls_exchange(https, config, server_name(&sni), &sent, usize::MAX);
    assert!(reply.starts_with(b"HTTP/1.1 200 OK"), "{reply:?}");
    let got = f.wait_for(1);
    let i = &got[0];
    assert!(i.request_unmatched);
    assert_eq!(i.sni.as_deref(), Some(sni.as_str()));
    let host = i.host.as_deref().expect("host");
    assert_eq!(host.len(), wire::MAX_HOST_TEXT);
    assert!(host.starts_with(r"\xff\xff"), "{}", &host[..16]);
    assert!(host.bytes().all(|b| b.is_ascii_graphic()));
    assert_eq!(i.cut, ["host"]);
    let json = serde_json::to_vec(i).expect("json");
    assert!(json.len() <= wire::MAX_INTERACTION_JSON, "{}", json.len());
    let line = i.method.len() + i.target.len() + host.len();
    assert!(line <= wire::MAX_REQUEST_TEXT);
}

/// A `ClientHello` handshake message, built by hand: `version` as its
/// legacy version, the server name `sni`, and `signature_algorithms` only
/// when `sig_algs`. `extra` is appended to the extensions as given, so a
/// test can add a padding extension or break a length.
fn hello_message(version: [u8; 2], sni: &str, sig_algs: bool, extra: &[u8]) -> Vec<u8> {
    let u16_len = |n: usize| u16::try_from(n).expect("u16").to_be_bytes();
    let mut ext = Vec::new();
    let name = sni.as_bytes();
    let mut list = vec![0];
    list.extend_from_slice(&u16_len(name.len()));
    list.extend_from_slice(name);
    let mut sni_ext = u16_len(list.len()).to_vec();
    sni_ext.extend_from_slice(&list);
    for (ty, data) in [
        (0_u16, sni_ext),
        (10, vec![0, 4, 0, 0x1d, 0, 0x17]), // supported_groups: x25519, p256
        (11, vec![1, 0]),                   // ec_point_formats: uncompressed
    ] {
        ext.extend_from_slice(&ty.to_be_bytes());
        ext.extend_from_slice(&u16_len(data.len()));
        ext.extend_from_slice(&data);
    }
    if sig_algs {
        // signature_algorithms: ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256
        ext.extend_from_slice(&[0, 13, 0, 6, 0, 4, 4, 3, 8, 4]);
    }
    ext.extend_from_slice(extra);
    let mut body = version.to_vec();
    body.extend_from_slice(&[7; 32]); // random
    body.push(0); // no session id
    // ECDHE-ECDSA and ECDHE-RSA AES-128-GCM, and two TLS 1.0 CBC suites.
    body.extend_from_slice(&[0, 8, 0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x09, 0xc0, 0x13]);
    body.extend_from_slice(&[1, 0]); // null compression
    body.extend_from_slice(&u16_len(ext.len()));
    body.extend_from_slice(&ext);
    let len = u32::try_from(body.len()).expect("len").to_be_bytes();
    let mut message = vec![1, len[1], len[2], len[3]];
    message.extend_from_slice(&body);
    message
}

/// `message` in handshake records, cut before each offset in `cuts`.
fn records(message: &[u8], version: [u8; 2], cuts: &[usize]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut from = 0;
    for &to in cuts.iter().chain(std::iter::once(&message.len())) {
        let part = &message[from..to];
        out.push(22);
        out.extend_from_slice(&version);
        out.extend_from_slice(&u16::try_from(part.len()).expect("u16").to_be_bytes());
        out.extend_from_slice(part);
        from = to;
    }
    out
}

/// Sends `bytes` from [`TARGET`], half-closes, and reads until the server
/// closes, with no HTTP bytes ever sent.
///
/// The server may close as soon as it has judged a malformed or oversized
/// hello, before this side has written everything or half-closed (bn-21sg).
/// A write or shutdown that fails because the peer already closed is that
/// close, which is what this waits for; any other error fails the test.
fn hello_then_close(https: SocketAddr, bytes: &[u8]) {
    let mut sock = target_tcp(https);
    let peer_closed = |e: &std::io::Error| {
        matches!(
            e.kind(),
            std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::NotConnected
        )
    };
    match sock.write_all(bytes) {
        Ok(()) => {}
        Err(e) if peer_closed(&e) => return,
        Err(e) => panic!("send: {e}"),
    }
    match sock.shutdown(std::net::Shutdown::Write) {
        Ok(()) => {}
        Err(e) if peer_closed(&e) => return,
        Err(e) => panic!("shutdown: {e}"),
    }
    closed_within(&sock, Duration::from_secs(10));
}

/// bn-qmt1 review th-3izu3c: the SNI is read from the raw `ClientHello`,
/// whatever rustls then makes of it. A TLS 1.2 hello without
/// `signature_algorithms` and a TLS 1.0 hello, both refused by rustls
/// before it picks a certificate, each still give one row, as does a hello
/// split across two records.
#[test]
fn a_hello_rustls_refuses_still_records_its_sni() {
    let (f, _, https) = https_fixture(Limits::default());
    let cases = [
        ("tls12-no-sig-algs", [3, 3], [3, 3], false, vec![]),
        ("tls10", [3, 1], [3, 1], true, vec![]),
        ("two-records", [3, 3], [3, 1], true, vec![40]),
    ];
    for (n, (case, version, record_version, sig_algs, cuts)) in cases.into_iter().enumerate() {
        let label = f.mint().label;
        let sni = format!("{label}.oob.test");
        let message = hello_message(version, &sni, sig_algs, &[]);
        hello_then_close(https, &records(&message, record_version, &cuts));
        let got = f.wait_for(n + 1);
        assert_eq!(got.len(), n + 1, "{case}: {got:?}");
        let row = &got[n];
        assert!(row.no_request, "{case}");
        assert_eq!(row.label, label, "{case}");
        assert_eq!(row.sni.as_deref(), Some(sni.as_str()), "{case}");
    }
}

/// A TLS 1.2 hello for `sni` in 16 KiB records that are exactly `raw`
/// bytes on the wire, a padding extension making up the size.
fn sized_hello(sni: &str, raw: usize) -> Vec<u8> {
    let wire = |pad: usize| {
        let mut padding = vec![0, 21];
        padding.extend_from_slice(&u16::try_from(pad).expect("u16").to_be_bytes());
        padding.resize(4 + pad, 0);
        let message = hello_message([3, 3], sni, true, &padding);
        let cuts: Vec<usize> = (1..message.len().div_ceil(16_384))
            .map(|i| i * 16_384)
            .collect();
        records(&message, [3, 3], &cuts)
    };
    let base = wire(0).len();
    // Each padding byte adds one byte, and a new record adds five more.
    let mut pad = raw.saturating_sub(base);
    while wire(pad).len() > raw {
        pad -= 1;
    }
    let bytes = wire(pad);
    assert_eq!(bytes.len(), raw, "no padding gives exactly {raw} bytes");
    bytes
}

/// bn-qmt1 review th-3izu3c, round 2: the read-ahead bound is rustls's own
/// (`client_hello::MAX_HELLO`), so a hello rustls reads is recorded: one
/// with 40 000 bytes of padding, and one of exactly the limit.
#[test]
fn a_hello_up_to_the_rustls_limit_records_its_sni() {
    let (f, _, https) = https_fixture(Limits::default());
    let label = f.mint().label;
    let sni = format!("{label}.oob.test");
    let mut padding = vec![0, 21];
    padding.extend_from_slice(&40_000_u16.to_be_bytes());
    padding.resize(4 + 40_000, 0);
    let message = hello_message([3, 3], &sni, true, &padding);
    let cuts: Vec<usize> = (1..message.len().div_ceil(16_384))
        .map(|i| i * 16_384)
        .collect();
    hello_then_close(https, &records(&message, [3, 3], &cuts));
    assert_eq!(f.wait_for(1).len(), 1, "40 000 bytes of padding");
    hello_then_close(https, &sized_hello(&sni, client_hello::MAX_HELLO));
    let got = f.wait_for(2);
    assert_eq!(got.len(), 2, "at the limit: {got:?}");
    assert!(got.iter().all(|r| r.no_request && r.label == label));
}

/// bn-qmt1: a hello whose lengths do not add up, or one byte past rustls's
/// limit, gives no row, and the listener goes on: a good hello afterwards
/// is recorded.
#[test]
fn a_malformed_or_oversized_hello_gives_no_row() {
    let (f, _, https) = https_fixture(Limits::default());
    let label = f.mint().label;
    let sni = format!("{label}.oob.test");
    // One extension claims more bytes than the extensions hold.
    let mut message = hello_message([3, 3], &sni, true, &[0, 21, 0, 9, 0]);
    hello_then_close(https, &records(&message, [3, 3], &[]));
    // The extensions' total length is one short.
    message = hello_message([3, 3], &sni, true, &[]);
    // The handshake header, version, random, session id, the suites and
    // their length, compression: the extensions' length is next.
    let at = 4 + 2 + 32 + 1 + 10 + 2;
    let total = u16::from_be_bytes([message[at], message[at + 1]]) - 1;
    message[at..at + 2].copy_from_slice(&total.to_be_bytes());
    hello_then_close(https, &records(&message, [3, 3], &[]));
    // A first record that is no handshake (an alert).
    hello_then_close(https, &[21, 3, 3, 0, 2, 2, 40]);
    // An SSLv2-compatible hello.
    hello_then_close(https, &[0x80, 0x2e, 1, 3, 1, 0, 0x15, 0, 0, 0, 0x10]);
    // One byte past the limit, which rustls refuses as well.
    hello_then_close(https, &sized_hello(&sni, client_hello::MAX_HELLO + 1));
    // The listener still records a good hello, and only it.
    let good = hello_message([3, 3], &sni, true, &[]);
    hello_then_close(https, &records(&good, [3, 3], &[]));
    let got = f.wait_for(1);
    std::thread::sleep(Duration::from_millis(300));
    let got_after = f.listed();
    assert_eq!(got_after.len(), 1, "{got_after:?}");
    assert_eq!(got, got_after);
    assert!(got[0].no_request);
    // Only the hello past the limit reached it (bn-3fzd).
    assert_eq!(f.reached("https-hello-bytes"), 1);
}

/// bn-qmt1: a client that stalls in the handshake is cut at the handshake
/// timeout, before or after its `ClientHello`; after it, its label SNI is
/// still one row.
#[test]
fn a_stalled_handshake_is_cut_at_the_timeout() {
    let timeout = Duration::from_secs(1);
    let limits = Limits {
        handshake_timeout: timeout,
        ..Limits::default()
    };
    let (f, _, https) = https_fixture(limits);
    let label = f.mint().label;
    // Nothing at all.
    let sock = target_tcp(https);
    let took = closed_within(&sock, timeout + Duration::from_secs(5));
    assert!(took >= Duration::from_millis(900), "{took:?}");
    // A ClientHello with the label, then nothing.
    let sni = format!("{label}.oob.test");
    let mut conn =
        rustls::ClientConnection::new(refusing_client(), server_name(&sni)).expect("client");
    let mut hello = Vec::new();
    conn.write_tls(&mut hello).expect("hello");
    let mut sock = target_tcp(https);
    sock.write_all(&hello).expect("send");
    let took = closed_within(&sock, timeout + Duration::from_secs(5));
    assert!(took >= Duration::from_millis(900), "{took:?}");
    let got = f.wait_for(1);
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(got[0].no_request);
    assert_eq!(got[0].sni.as_deref(), Some(sni.as_str()));
    assert_eq!(f.reached("https-handshake-ms"), 2);
}

#[test]
fn a_key_others_can_read_is_refused_with_the_fix() {
    for mode in [0o640, 0o604, 0o644] {
        let certs = tempfile::tempdir().expect("tempdir");
        let (cert, key, _) = test_cert(certs.path(), mode);
        let domain = DomainConfig {
            https: Some(HttpsConfig {
                addr: "127.0.0.1:0".parse().expect("addr"),
                cert,
                key: key.clone(),
            }),
            ..DomainConfig::new(DOMAIN)
        };
        let (_dir, data, _) = data_dir();
        let err = server::start_with(
            &config(&data, Limits::default()),
            Some(&domain),
            Arc::new(NoSuch::default()),
        )
        .expect_err("refused");
        let StartError::Https(supplied @ SuppliedError::KeyMode { .. }) = &err else {
            panic!("{err:?}");
        };
        assert_eq!(supplied.fix(), format!("chmod 600 {}", key.display()));
        assert!(err.to_string().contains("can read"), "{err}");
    }
    // A key that does not belong to the certificate.
    let certs = tempfile::tempdir().expect("tempdir");
    let (cert, _, _) = test_cert(certs.path(), 0o600);
    let other = tempfile::tempdir().expect("tempdir");
    let (_, key, _) = test_cert(other.path(), 0o600);
    let domain = DomainConfig {
        https: Some(HttpsConfig {
            addr: "127.0.0.1:0".parse().expect("addr"),
            cert,
            key,
        }),
        ..DomainConfig::new(DOMAIN)
    };
    let (_dir, data, _) = data_dir();
    let err = server::start_with(
        &config(&data, Limits::default()),
        Some(&domain),
        Arc::new(NoSuch::default()),
    )
    .expect_err("refused");
    assert!(
        matches!(err, StartError::Https(SuppliedError::Tls(_))),
        "{err:?}"
    );
}

#[test]
fn flags_are_checked_before_anything_is_bound() {
    let (_dir, data, _) = data_dir();
    let start = |d: DomainConfig| {
        server::start_with(
            &config(&data, Limits::default()),
            Some(&d),
            Arc::new(NoSuch::default()),
        )
        .map(|_| ())
    };
    let base = DomainConfig::new(DOMAIN);
    let err = start(DomainConfig {
        ns: vec!["ns1.oob.test".to_owned()],
        ..base.clone()
    });
    assert!(
        matches!(err, Err(StartError::Needs { flag: "--ns", .. })),
        "{err:?}"
    );
    let err = start(DomainConfig {
        public_ip: vec!["192.0.2.1".parse().expect("ip")],
        ..base
    });
    assert!(
        matches!(
            err,
            Err(StartError::Needs {
                flag: "--public-ip",
                ..
            })
        ),
        "{err:?}"
    );
    let long = format!("{0}.{0}.{0}.{0}.test", "a".repeat(55));
    for domain in ["", "-x.test", "a..b", &long] {
        let err = start(DomainConfig::new(domain));
        assert!(
            matches!(err, Err(StartError::Domain(_))),
            "{domain}: {err:?}"
        );
    }
    let err = start(DomainConfig {
        ns: Vec::new(),
        ..domain_config()
    });
    assert!(
        matches!(err, Err(StartError::Zone(dns::ZoneError::NoNs))),
        "{err:?}"
    );
    let err = start(DomainConfig {
        public_ip: vec!["0.0.0.0".parse().expect("ip")],
        ..domain_config()
    });
    assert!(matches!(err, Err(StartError::PublicIp(_))), "{err:?}");
    let err = start(DomainConfig {
        ns: vec!["not a name".to_owned()],
        ..domain_config()
    });
    assert!(matches!(err, Err(StartError::Ns(_))), "{err:?}");
    // The DNS listener's TCP side may not take the API's address.
    let api = "127.0.0.1:47123".parse().expect("addr");
    let mut c = config(&data, Limits::default());
    c.api = api;
    let err = server::start_with(
        &c,
        Some(&DomainConfig {
            dns: Some(api),
            ..domain_config()
        }),
        Arc::new(NoSuch::default()),
    );
    assert!(
        matches!(err, Err(StartError::SameAddresses("api", "dns"))),
        "{err:?}"
    );
}

#[test]
fn without_a_domain_nothing_new_is_active() {
    let (_dir, data, a) = data_dir();
    let server = server::start(&config(&data, Limits::default())).expect("start");
    assert_eq!(
        (server.dns(), server.https(), server.domain()),
        (None, None, None)
    );
    let f = Fixture {
        dir: tempfile::tempdir().expect("tempdir"),
        server: Some(server),
        a,
    };
    let minted = f.mint();
    assert_eq!(
        (minted.urls.host, minted.urls.https, minted.urls.dns),
        (None, None, None)
    );
    let health = f.health();
    assert_eq!(health.dns, None);
    assert_eq!(health.listeners.len(), 2);
    assert!(!health.limits.iter().any(|l| l.name.starts_with("dns-")));
    // A Host that would carry the label under some domain is not matched.
    let sent = format!("GET / HTTP/1.1\r\nHost: {}.oob.test\r\n\r\n", minted.label);
    assert_eq!(interact(f.server().http(), sent.as_bytes()), OK_KEEP);
    assert!(f.list().is_empty());
    drop(f.dir);
}

/// A resolver that names another name server, and counts its calls.
struct Elsewhere(AtomicU64);
impl Resolve for Elsewhere {
    fn ns(&self, _: &Name, _: Instant) -> Lookup<Vec<Name>> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Lookup::Found(vec![Name::host("ns1.registrar.example").expect("n")])
    }
    fn addrs(&self, _: &Name, _: Instant) -> Lookup<Vec<IpAddr>> {
        Lookup::Found(vec!["198.51.100.1".parse().expect("ip")])
    }
}

#[test]
fn the_delegation_check_asks_the_resolver_and_names_the_fix() {
    // Another server's listener as the "system" resolver: it answers the
    // apex NS with --ns, ns1.oob.test with --public-ip, and refuses
    // ns2.elsewhere.test. The real UDP client, on loopback only. Both bind
    // port 0; the second is given the address the first reports (bn-sby1).
    let resolving = fixture();
    let resolver = SystemResolver::with_servers(vec![resolving.dns()], Duration::from_secs(2));
    let f = fixture_with(Limits::default(), &domain_config(), Arc::new(resolver));
    let addr = f.dns();
    let health = f.health();
    let dns = health.dns.expect("dns");
    assert_eq!(dns.domain, DOMAIN);
    assert_eq!(dns.addr.as_deref(), Some(addr.to_string().as_str()));
    assert_eq!(dns.class.as_deref(), Some("loopback"));
    assert_eq!(dns.ns, ["ns1.oob.test", "ns2.elsewhere.test"]);
    assert_eq!(dns.public_ip, ["127.0.0.1", "::1"]);
    let d = dns.delegation.expect("checked at start");
    assert_eq!(d.status, wire::DELEGATED, "{d:?}");
    assert_eq!(d.found, ["ns1.oob.test", "ns2.elsewhere.test"]);
    assert_eq!(d.problem, None);
    assert!(d.ns[0].resolves_to_public_ip, "{:?}", d.ns[0]);
    assert_eq!(d.ns[0].addresses, ["127.0.0.1", "::1"]);
    assert!(!d.ns[1].resolves_to_public_ip);
    let problem = d.ns[1].problem.as_deref().expect("problem");
    assert!(problem.contains("REFUSED"), "{problem}");
    assert!(
        d.ns[1]
            .fix
            .as_deref()
            .is_some_and(|f| f.contains("127.0.0.1, ::1"))
    );
    // The check's own queries reached the resolver's listener: apex NS
    // (unmatched), ns1 A and AAAA (unmatched: ns1 is no label), ns2 refused
    // twice.
    let asked = resolving.health().dns.expect("the resolver's dns");
    assert_eq!(asked.queries.refused, 2);
    drop(f);
    drop(resolving);

    // Not delegated, and cached: two health requests, one check.
    let resolver = Arc::new(Elsewhere(AtomicU64::new(0)));
    let f = fixture_with(
        Limits::default(),
        &domain_config(),
        Arc::clone(&resolver) as Arc<dyn Resolve>,
    );
    let first = f.health().dns.and_then(|d| d.delegation).expect("result");
    let second = f.health().dns.and_then(|d| d.delegation).expect("result");
    assert_eq!(first, second);
    assert_eq!(
        resolver.0.load(Ordering::Relaxed),
        1,
        "at most once a minute"
    );
    assert_eq!(first.status, wire::NOT_DELEGATED);
    assert_eq!(first.found, ["ns1.registrar.example"]);
    assert!(
        first
            .problem
            .as_deref()
            .is_some_and(|p| p.contains("ns1.registrar.example"))
    );
    assert!(
        first
            .fix
            .as_deref()
            .is_some_and(|f| f.contains("set its NS records to ns1.oob.test, ns2.elsewhere.test"))
    );
    assert_eq!(f.server().delegation(), Some(first));

    // A resolver that does not answer: unresolvable, within the budget. A
    // socket that is bound and never read, held for the check.
    let silent = UdpSocket::bind("127.0.0.1:0").expect("a socket that never answers");
    let dead = silent.local_addr().expect("addr");
    let resolver = SystemResolver::with_servers(vec![dead], Duration::from_millis(300));
    let started = Instant::now();
    let f = fixture_with(Limits::default(), &domain_config(), Arc::new(resolver));
    assert!(started.elapsed() < Duration::from_secs(5));
    let d = f.server().delegation().expect("result");
    assert_eq!(d.status, wire::UNRESOLVABLE, "{d:?}");
    assert!(d.problem.is_some() && d.fix.is_some());
    drop(silent);
}

/// A hostile resolver on loopback: it answers every UDP query with TC set,
/// so the client asks again over TCP, where it declares `declared` bytes
/// and sends one byte a second for at most 12 seconds (with `drip_length`,
/// the second length byte only after 3 seconds).
struct Dripper {
    addr: SocketAddr,
    stop: Arc<std::sync::atomic::AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Dripper {
    fn start(declared: u16, drip_length: bool) -> Self {
        use std::sync::atomic::AtomicBool;
        // One UDP socket and one TCP listener on one port, bound once.
        let (udp, tcp, addr) = udp_tcp_pair(Ipv4Addr::LOCALHOST.into());
        tcp.set_nonblocking(true).expect("nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let tick = Duration::from_millis(100);
        let udp_stop = Arc::clone(&stop);
        let udp_thread = std::thread::spawn(move || {
            udp.set_read_timeout(Some(tick)).expect("timeout");
            let mut buf = [0_u8; 512];
            while !udp_stop.load(Ordering::Relaxed) {
                let Ok((n, peer)) = udp.recv_from(&mut buf) else {
                    continue;
                };
                // The query back as a response with TC: the question only.
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x82;
                let _ = udp.send_to(&reply, peer);
            }
        });
        let tcp_stop = Arc::clone(&stop);
        let tcp_thread = std::thread::spawn(move || {
            let mut conns = Vec::new();
            while !tcp_stop.load(Ordering::Relaxed) {
                let Ok((stream, _)) = tcp.accept() else {
                    std::thread::sleep(tick);
                    continue;
                };
                let stop = Arc::clone(&tcp_stop);
                conns.push(std::thread::spawn(move || {
                    drip(stream, declared, drip_length, &stop);
                }));
            }
            for c in conns {
                let _ = c.join();
            }
        });
        Self {
            addr,
            stop,
            threads: vec![udp_thread, tcp_thread],
        }
    }
}

/// Waits `gap`, or until the stop; false at the stop.
fn wait(gap: Duration, stop: &std::sync::atomic::AtomicBool) -> bool {
    let started = Instant::now();
    while started.elapsed() < gap {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

fn drip(
    mut stream: TcpStream,
    declared: u16,
    drip_length: bool,
    stop: &std::sync::atomic::AtomicBool,
) {
    stream.set_nonblocking(false).expect("blocking");
    let [high, low] = declared.to_be_bytes();
    // With `drip_length`, the second length byte comes after the budget.
    let length_gap = Duration::from_secs(if drip_length { 3 } else { 0 });
    if stream.write_all(&[high]).is_err()
        || !wait(length_gap, stop)
        || stream.write_all(&[low]).is_err()
    {
        return;
    }
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(12) {
        if stream.write_all(&[0]).is_err() || !wait(Duration::from_secs(1), stop) {
            return;
        }
    }
}

impl Drop for Dripper {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

#[test]
fn a_resolver_dripping_its_tcp_answer_cannot_hold_the_check_past_its_budget() {
    let budget = Duration::from_secs(2);
    // Some slack over the budget for a loaded machine; the dripper goes on
    // for 12 seconds, so a per-read timeout would blow far past it.
    let margin = Duration::from_millis(1500);
    let domain = Name::host(DOMAIN).expect("domain");
    let ns = [Name::host("ns1.oob.test").expect("ns")];
    let public: [IpAddr; 1] = ["127.0.0.1".parse().expect("ip")];
    std::thread::scope(|scope| {
        let cases = [
            // 65535 declared: refused before any of it is read.
            (u16::MAX, false, "more than 8192"),
            // A length the cap allows, its body one byte a second.
            (600, false, "no answer in time"),
            // The length itself cut: its second byte after the budget.
            (600, true, "no answer length in time"),
        ];
        let runs: Vec<_> = cases
            .into_iter()
            .map(|(declared, drip_length, why)| {
                let (domain, ns, public) = (&domain, &ns, &public);
                scope.spawn(move || {
                    let dripper = Dripper::start(declared, drip_length);
                    // A per-query timeout past the budget: only the deadline
                    // can stop the lookup in time.
                    let resolver =
                        SystemResolver::with_servers(vec![dripper.addr], Duration::from_secs(30));
                    let started = Instant::now();
                    let d = teapot_oob::delegation::check(
                        domain,
                        ns,
                        public,
                        &resolver,
                        time::OffsetDateTime::now_utc(),
                        budget,
                    );
                    let took = started.elapsed();
                    (declared, drip_length, why, took, d)
                })
            })
            .collect();
        for run in runs {
            let (declared, drip_length, why, took, d) = run.join().expect("case");
            let case = format!("declared {declared}, drip length {drip_length}");
            assert!(took < budget + margin, "{case}: took {took:?}");
            assert_eq!(d.status, wire::UNRESOLVABLE, "{case}: {d:?}");
            let problem = d.problem.as_deref().expect("problem");
            assert!(problem.contains(why), "{case}: {problem}");
            if declared == u16::MAX {
                assert!(took < budget, "{case}: refused at once, took {took:?}");
            }
        }
        // serve starts within the budget too: its first check is the
        // dripper's.
        scope.spawn(|| {
            let dripper = Dripper::start(600, false);
            let resolver =
                SystemResolver::with_servers(vec![dripper.addr], Duration::from_secs(30));
            let domain = DomainConfig {
                dns_limits: DnsLimits {
                    delegation_budget: budget,
                    ..DnsLimits::default()
                },
                ..domain_config()
            };
            let started = Instant::now();
            let f = fixture_with(Limits::default(), &domain, Arc::new(resolver));
            let took = started.elapsed();
            assert!(took < budget + margin, "serve took {took:?} to start");
            let d = f.server().delegation().expect("result");
            assert_eq!(d.status, wire::UNRESOLVABLE, "{d:?}");
            // The check used its whole budget: health counts it (bn-3fzd).
            assert_eq!(f.reached("dns-delegation-budget-ms"), 1);
        });
    });
}

/// A resolver on loopback for the client side of the delegation check: it
/// answers each UDP query with `udp(query)` and each TCP query with
/// `tcp(query)`.
struct Scripted {
    addr: SocketAddr,
    stop: Arc<std::sync::atomic::AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Scripted {
    fn start(udp: fn(&[u8]) -> Vec<u8>, tcp: fn(&[u8]) -> Vec<u8>) -> Self {
        use std::sync::atomic::AtomicBool;
        let (udp_socket, listener, addr) = udp_tcp_pair(Ipv4Addr::LOCALHOST.into());
        listener.set_nonblocking(true).expect("nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let tick = Duration::from_millis(50);
        let udp_stop = Arc::clone(&stop);
        let udp_thread = std::thread::spawn(move || {
            udp_socket.set_read_timeout(Some(tick)).expect("timeout");
            let mut buf = [0_u8; 512];
            while !udp_stop.load(Ordering::Relaxed) {
                if let Ok((n, peer)) = udp_socket.recv_from(&mut buf) {
                    let _ = udp_socket.send_to(&udp(&buf[..n]), peer);
                }
            }
        });
        let tcp_stop = Arc::clone(&stop);
        let tcp_thread = std::thread::spawn(move || {
            while !tcp_stop.load(Ordering::Relaxed) {
                let Ok((stream, _)) = listener.accept() else {
                    std::thread::sleep(tick);
                    continue;
                };
                stream.set_nonblocking(false).expect("blocking");
                let mut stream = bounded_within(stream, Duration::from_secs(2));
                let mut len = [0_u8; 2];
                if stream.read_exact(&mut len).is_err() {
                    continue;
                }
                let mut msg = vec![0_u8; usize::from(u16::from_be_bytes(len))];
                if stream.read_exact(&mut msg).is_err() {
                    continue;
                }
                let reply = tcp(&msg);
                let mut framed = u16::try_from(reply.len())
                    .expect("len")
                    .to_be_bytes()
                    .to_vec();
                framed.extend_from_slice(&reply);
                let _ = stream.write_all(&framed);
            }
        });
        Self {
            addr,
            stop,
            threads: vec![udp_thread, tcp_thread],
        }
    }
}

impl Drop for Scripted {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

/// The answer of a server for `oob.test` with `ns1.oob.test` and
/// `ns2.elsewhere.test` at 127.0.0.1: what the scripted resolvers send
/// whole.
fn zone_answer(query: &[u8]) -> Vec<u8> {
    let zone = dns::Zone::new(
        Name::host(DOMAIN).expect("domain"),
        vec![
            Name::host("ns1.oob.test").expect("ns"),
            Name::host("ns2.elsewhere.test").expect("ns"),
        ],
        &["127.0.0.1".parse().expect("ip")],
        1,
    )
    .expect("zone");
    match dns::parse_query(query) {
        dns::Parsed::Query(q) => zone.answer(&q),
        other => panic!("{other:?}"),
    }
}

fn check_with(resolver: &SystemResolver) -> wire::Delegation {
    teapot_oob::delegation::check(
        &Name::host(DOMAIN).expect("domain"),
        &[
            Name::host("ns1.oob.test").expect("ns"),
            Name::host("ns2.elsewhere.test").expect("ns"),
        ],
        &["127.0.0.1".parse().expect("ip")],
        resolver,
        time::OffsetDateTime::now_utc(),
        Duration::from_secs(5),
    )
}

/// Review th-1e96xo: a UDP answer with `TC` whose answer section is cut
/// (one record announced, none sent) still makes the client ask over TCP,
/// for NS, A and AAAA alike, and the TCP answer decides.
#[test]
fn a_truncated_udp_answer_cut_inside_its_records_is_asked_again_over_tcp() {
    fn cut(query: &[u8]) -> Vec<u8> {
        let mut reply = query.to_vec();
        // QR, TC and RA beside the query's RD; one answer record, absent.
        reply[2] |= 0x82;
        reply[3] |= 0x80;
        reply[6..8].copy_from_slice(&1_u16.to_be_bytes());
        reply
    }
    let resolver = Scripted::start(cut, zone_answer);
    let d = check_with(&SystemResolver::with_servers(
        vec![resolver.addr],
        Duration::from_secs(2),
    ));
    assert_eq!(d.status, wire::DELEGATED, "{d:?}");
    assert_eq!(d.found, ["ns1.oob.test", "ns2.elsewhere.test"]);
    assert!(d.ns[0].resolves_to_public_ip, "{:?}", d.ns[0]);
    assert_eq!(d.ns[0].addresses, ["127.0.0.1"]);
}

/// Review th-spdaa5: answer records owned by another name than the one
/// asked count for nothing. The resolver answers the apex NS query with an
/// NS record of `unrelated.test` naming `--ns`, and each A query with an A
/// record of `unrelated.test` holding the `--public-ip`.
#[test]
fn answer_records_of_another_owner_count_for_nothing() {
    fn elsewhere(query: &[u8]) -> Vec<u8> {
        let qtype = u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]);
        let mut reply = query.to_vec();
        reply[2] |= 0x84;
        let mut rr = Vec::new();
        for label in ["unrelated", "test"] {
            rr.push(u8::try_from(label.len()).expect("len"));
            rr.extend_from_slice(label.as_bytes());
        }
        rr.push(0);
        let data: Vec<u8> = match qtype {
            dns::rtype::NS => b"\x03ns1\x03oob\x04test\x00".to_vec(),
            dns::rtype::A => vec![127, 0, 0, 1],
            _ => return reply,
        };
        rr.extend_from_slice(&qtype.to_be_bytes());
        rr.extend_from_slice(&dns::CLASS_IN.to_be_bytes());
        rr.extend_from_slice(&60_u32.to_be_bytes());
        rr.extend_from_slice(&u16::try_from(data.len()).expect("len").to_be_bytes());
        rr.extend_from_slice(&data);
        reply[6..8].copy_from_slice(&1_u16.to_be_bytes());
        reply.extend_from_slice(&rr);
        reply
    }
    let resolver = Scripted::start(elsewhere, elsewhere);
    let d = check_with(&SystemResolver::with_servers(
        vec![resolver.addr],
        Duration::from_secs(2),
    ));
    assert_eq!(d.status, wire::NOT_DELEGATED, "{d:?}");
    assert_eq!(d.found, Vec::<String>::new());
    assert!(
        d.problem
            .as_deref()
            .is_some_and(|p| p.contains("has no NS records")),
        "{d:?}"
    );
    for ns in &d.ns {
        assert!(!ns.resolves_to_public_ip, "{ns:?}");
        assert_eq!(ns.addresses, Vec::<String>::new());
    }
}

/// Review th-1xhtwd: `/v1/health` counts the bytes of every UDP datagram
/// received (dropped ones too) and of every reply sent, so the reflection
/// ratio is visible; replies are at most twice the queries.
#[test]
fn health_counts_udp_bytes_in_and_out() {
    let f = fixture();
    let label = f.mint().label;
    let before = f.health().dns.expect("dns").queries;
    assert_eq!((before.udp_bytes_in, before.udp_bytes_out), (0, 0));
    let (mut sent, mut received) = (0, 0);
    for msg in [
        // Answered whole: one A record.
        query(&format!("{label}.oob.test"), dns::rtype::A),
        // Two NS records: TC with the question alone.
        query(DOMAIN, dns::rtype::NS),
        // Out of the zone: REFUSED.
        query("example.com", dns::rtype::A),
    ] {
        let reply = udp(f.dns(), &msg).expect("an answer");
        assert!(reply.len() <= 2 * msg.len());
        sent += msg.len();
        received += reply.len();
    }
    // A response is dropped unanswered, but its bytes came in.
    let mut response = query(DOMAIN, dns::rtype::A);
    response[2] |= 0x80;
    assert_eq!(udp_dropped(f.dns(), &response), None);
    sent += response.len();
    let q = f.health().dns.expect("dns").queries;
    assert_eq!(q.udp_bytes_in, sent as u64);
    assert_eq!(q.udp_bytes_out, received as u64);
    assert!(q.udp_bytes_out <= 2 * q.udp_bytes_in);
}

/// bn-3fzd: with every listener running, health lists every bound of the
/// one table, each with its value.
#[test]
fn health_lists_every_bound_with_every_listener() {
    let (f, _, _) = https_fixture(Limits::default());
    let h = f.health();
    let names: Vec<&str> = h.limits.iter().map(|l| l.name.as_str()).collect();
    let all: Vec<&str> = Bound::ALL.iter().map(|b| b.name()).collect();
    assert_eq!(names, all);
    let value = |n: &str| h.limits.iter().find(|l| l.name == n).expect(n).value;
    assert_eq!(value("https-hello-bytes"), 0xffff);
    assert_eq!(value("dns-tcp-idle-ms"), 10_000);
    assert_eq!(value("dns-tcp-read-ms"), 10_000);
    assert_eq!(value("dns-udp-reply-bytes"), 512);
    assert_eq!(value("dns-udp-reply-ratio"), 2);
    assert_eq!(value("dns-delegation-budget-ms"), 5_000);
}

/// bn-3fzd: a DNS TCP connection that sends nothing and one that stops
/// inside a message are counted under their own timeouts.
#[test]
fn dns_tcp_idle_and_read_timeouts_are_counted_apart() {
    let domain = DomainConfig {
        dns_limits: DnsLimits {
            tcp_idle: Duration::from_millis(300),
            tcp_read: Duration::from_millis(300),
            ..DnsLimits::default()
        },
        ..domain_config()
    };
    let f = fixture_with(Limits::default(), &domain, Arc::new(NoSuch::default()));
    let idle = target_tcp(f.dns());
    closed_within(&idle, Duration::from_secs(5));
    assert_eq!(
        (f.reached("dns-tcp-idle-ms"), f.reached("dns-tcp-read-ms")),
        (1, 0)
    );
    // A length of 30, then 3 of its bytes.
    let mut part = target_tcp(f.dns());
    part.write_all(&[0, 30, 1, 2, 3]).expect("send");
    closed_within(&part, Duration::from_secs(5));
    assert_eq!(
        (f.reached("dns-tcp-idle-ms"), f.reached("dns-tcp-read-ms")),
        (1, 1)
    );
}
