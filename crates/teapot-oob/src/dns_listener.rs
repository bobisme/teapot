//! The DNS listener (`--dns`, bn-bze7; notes/oob-layout.md section 8): an
//! authoritative-only answerer for names at or under `--domain`, on UDP and
//! TCP at one address.
//!
//! - It never recurses, never forwards and never asks anyone anything. A
//!   name outside the domain is answered `REFUSED`; a name at or under it is
//!   answered from [`crate::dns::Zone`] alone.
//! - Every query is counted against two rate bounds before it is read: at
//!   most [`DnsLimits::per_source`] a second from one source (an IPv4
//!   address, or an IPv6 /64) and [`DnsLimits::global`] a second in all.
//!   Past either it is dropped unanswered (over TCP, the connection is
//!   closed) and counted. The table of sources holds at most
//!   [`DnsLimits::global`] entries, since only admitted queries enter it.
//! - A query whose leftmost label is a minted label is recorded (protocol
//!   `dns`): the name as received, type, class, transport, source and the
//!   raw message with its SHA-256, through the store's one gate
//!   ([`crate::store`]'s `Ledger`), before it is answered. A full store
//!   refuses and counts. Any other query at or under the domain goes the
//!   unmatched path, with its bounds.
//! - A UDP source address is a claim: anyone can forge it. A query over UDP
//!   is recorded with `source_verified` false, and an unmatched one is only
//!   counted, never kept per source, so forged sources cannot take the
//!   unmatched table from genuine TCP ones (bn-1at0, review th-3ducdw).
//!   Over TCP the handshake shows the peer receives at its address.
//! - Every UDP reply, of every kind, passes [`crate::dns::udp_reply`] as it
//!   is sent: at most twice the query and at most 512 bytes, else `TC` with
//!   the question alone, so the resolver asks again over TCP and gets the
//!   whole answer there. The bytes of every datagram received and every
//!   reply sent are counted, so `/v1/health` shows the reflection ratio.
//! - TCP: at most [`DnsLimits::tcp_connections`] connections, each at most
//!   [`DnsLimits::tcp_queries`] messages of at most 512 bytes, the next one
//!   within [`DnsLimits::tcp_idle`] and each whole within
//!   [`DnsLimits::tcp_read`].

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::io::{AsyncReadExt as _, AsyncWriteExt as _};
use asupersync::net::{TcpListener, TcpStream, UdpSocket};
use time::OffsetDateTime;

use crate::delegation::Delegations;
use crate::dns::{self, Dropped, Parsed, Place, Transport, Zone};
use crate::label::Label;
use crate::limits::Bound;
use crate::server::{Shared, Unmatched, WRITE_TIMEOUT, accept_loop};
use crate::store::{DnsFields, Protocol, Record};

/// The DNS listener's bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsLimits {
    /// Queries a second from one IPv4 address or IPv6 /64.
    pub per_source: u32,
    /// Queries a second in all.
    pub global: u32,
    /// TCP connections at once.
    pub tcp_connections: usize,
    /// Messages on one TCP connection.
    pub tcp_queries: usize,
    /// Time to wait for the next TCP message.
    pub tcp_idle: Duration,
    /// Time for one TCP message, from its first byte.
    pub tcp_read: Duration,
    /// The most one delegation check takes, every lookup included
    /// ([`crate::delegation`]).
    pub delegation_budget: Duration,
}

impl Default for DnsLimits {
    fn default() -> Self {
        Self {
            per_source: 50,
            global: 500,
            tcp_connections: 64,
            tcp_queries: 16,
            tcp_idle: Duration::from_secs(10),
            tcp_read: Duration::from_secs(10),
            delegation_budget: crate::delegation::CHECK_BUDGET,
        }
    }
}

/// What the rate bounds say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    /// Answer it.
    Yes,
    /// Its source sent [`DnsLimits::per_source`] this second already.
    Source,
    /// [`DnsLimits::global`] arrived this second already.
    Global,
}

/// Fixed one-second windows (module docs).
#[derive(Debug)]
pub struct Rate {
    per_source: u32,
    global: u32,
    start: Instant,
    window: Mutex<Window>,
}

#[derive(Debug, Default)]
struct Window {
    second: u64,
    global: u32,
    sources: HashMap<u128, u32>,
}

/// The rate key of a source: an IPv4 address, or an IPv6 address's /64.
fn source_key(ip: IpAddr) -> u128 {
    match ip.to_canonical() {
        IpAddr::V4(v4) => (0xffff_u128 << 32) | u128::from(u32::from(v4)),
        IpAddr::V6(v6) => (u128::from(v6) >> 64) << 64,
    }
}

impl Rate {
    /// Bounds of `per_source` and `global` queries a second.
    #[must_use]
    pub fn new(per_source: u32, global: u32) -> Self {
        Self {
            per_source,
            global,
            start: Instant::now(),
            window: Mutex::new(Window::default()),
        }
    }

    /// Counts one query from `ip` now.
    pub fn admit(&self, ip: IpAddr) -> Admit {
        self.admit_at(ip, self.start.elapsed().as_secs())
    }

    /// Counts one query from `ip` in second `second`.
    pub fn admit_at(&self, ip: IpAddr, second: u64) -> Admit {
        let mut w = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        if w.second != second {
            w.second = second;
            w.global = 0;
            w.sources.clear();
        }
        let key = source_key(ip);
        let from = w.sources.get(&key).copied().unwrap_or(0);
        if from >= self.per_source {
            return Admit::Source;
        }
        if w.global >= self.global {
            return Admit::Global;
        }
        w.global += 1;
        w.sources.insert(key, from + 1);
        Admit::Yes
    }
}

/// Counters of the DNS listener since this `serve` started that are no
/// bound; its bounds are counted in [`Shared::reached`].
#[derive(Debug, Default)]
pub struct DnsCounters {
    /// Answered for a name at or under the domain.
    pub answered: AtomicU64,
    /// Answered `REFUSED`.
    pub refused: AtomicU64,
    /// Unreadable: answered `FORMERR`/`NOTIMP`, or dropped; one longer than
    /// 512 bytes also reaches `dns-query-bytes`.
    pub malformed: AtomicU64,
    /// Sent truncated over UDP.
    pub truncated: AtomicU64,
    /// Bytes of every UDP datagram received, dropped ones included.
    pub udp_bytes_in: AtomicU64,
    /// Bytes of every UDP reply sent.
    pub udp_bytes_out: AtomicU64,
}

/// The DNS listener's state.
#[derive(Debug)]
pub struct DnsState {
    /// The bound address (UDP and TCP).
    pub addr: SocketAddr,
    /// What it answers.
    pub zone: Zone,
    /// `--public-ip`.
    pub public_ip: Vec<IpAddr>,
    /// The bounds.
    pub limits: DnsLimits,
    /// The rate bounds.
    pub rate: Rate,
    /// The counters.
    pub counters: DnsCounters,
    /// The delegation check.
    pub delegations: Delegations,
}

fn add(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// Answers one message from `peer`; `None` drops it (and, over TCP, closes
/// the connection). A query at or under the domain is saved first.
async fn answer(
    shared: &Arc<Shared>,
    dns: &DnsState,
    msg: &[u8],
    peer: SocketAddr,
    transport: Transport,
) -> Option<Vec<u8>> {
    let started = OffsetDateTime::now_utc();
    let c = &dns.counters;
    match dns.rate.admit(peer.ip()) {
        Admit::Yes => {}
        Admit::Source => {
            shared.reach(Bound::DnsPerSource);
            return None;
        }
        Admit::Global => {
            shared.reach(Bound::DnsGlobal);
            return None;
        }
    }
    let query = match dns::parse_query(msg) {
        Parsed::Query(query) => query,
        Parsed::Error { id, flags, rcode } => {
            add(&c.malformed);
            return Some(dns::error_answer(id, flags, rcode));
        }
        Parsed::Dropped(why) => {
            add(&c.malformed);
            if why == Dropped::Oversized {
                shared.reach(Bound::DnsQueryBytes);
            }
            return None;
        }
    };
    let reply = dns.zone.answer(&query);
    let label = match dns.zone.place(&query.name) {
        Place::Outside => {
            add(&c.refused);
            return Some(reply);
        }
        Place::Apex => None,
        Place::Under(first) => Label::parse(first),
    };
    add(&c.answered);
    let fields = DnsFields {
        name: query.name.presentation(),
        qtype: query.qtype,
        qclass: query.qclass,
        transport,
    };
    let raw = msg.to_vec();
    let pending = match label {
        Some(label) => Ok(Record {
            label,
            received_at: started,
            source: peer,
            local: dns.addr,
            method: Vec::new(),
            target: Vec::new(),
            host: None,
            head: Vec::new(),
            head_truncated: false,
            body: Vec::new(),
            body_truncated: false,
            raw,
            protocol: Protocol::Dns,
            sni: None,
            dns: Some(fields),
            note: None,
            no_request: false,
            request_unmatched: false,
        }),
        None => Err(Unmatched {
            raw,
            source: peer.ip(),
            protocol: Protocol::Dns,
            // The rule a record's `source_verified` follows (module docs).
            source_verified: transport.verifies_source(),
        }),
    };
    crate::server::save(Arc::clone(shared), pending).await;
    Some(reply)
}

/// The UDP side.
pub async fn serve_udp(cx: Cx, mut socket: UdpSocket, shared: Arc<Shared>) {
    let Some(dns) = shared.dns() else {
        return;
    };
    // Room for any datagram, so a long one is seen as long.
    let mut buf = vec![0_u8; 65_536];
    loop {
        let (n, peer) = match socket.recv_from(&mut buf).await {
            Ok(got) => got,
            Err(_) if cx.is_cancel_requested() => break,
            Err(e) => {
                tracing::debug!(error = %e, "dns recv failed");
                continue;
            }
        };
        let peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
        dns.counters
            .udp_bytes_in
            .fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
        let msg = buf[..n].to_vec();
        let Some(reply) = answer(&shared, dns, &msg, peer, Transport::Udp).await else {
            continue;
        };
        // The one place every UDP reply passes: at most twice the query.
        let bound = dns::udp_bound(msg.len());
        if reply.len() > bound {
            shared.reach(if bound < dns::MAX_UDP_ANSWER {
                Bound::DnsUdpReplyRatio
            } else {
                Bound::DnsUdpReplyBytes
            });
        }
        let Some(reply) = dns::udp_reply(&msg, reply) else {
            continue;
        };
        if dns::is_truncated(&reply) {
            add(&dns.counters.truncated);
        }
        if socket.send_to(&reply, peer).await.is_ok() {
            dns.counters.udp_bytes_out.fetch_add(
                u64::try_from(reply.len()).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
        }
    }
}

/// The TCP side.
pub async fn serve_tcp(cx: Cx, listener: TcpListener, shared: Arc<Shared>) {
    let Some(dns) = shared.dns() else {
        return;
    };
    let counted = Arc::clone(&shared);
    accept_loop(
        cx,
        listener,
        dns.limits.tcp_connections,
        move || counted.reach(Bound::DnsTcpConnections),
        move |cx, stream, peer| {
            let shared = Arc::clone(&shared);
            async move { tcp_connection(&cx, stream, peer, &shared).await }
        },
    )
    .await;
}

async fn tcp_connection(cx: &Cx, mut stream: TcpStream, peer: SocketAddr, shared: &Arc<Shared>) {
    let Some(dns) = shared.dns() else {
        return;
    };
    let peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
    let limits = dns.limits;
    let c = &dns.counters;
    let mut served = 0;
    loop {
        if served == limits.tcp_queries {
            shared.reach(Bound::DnsTcpQueries);
            break;
        }
        let mut len = [0_u8; 2];
        match asupersync::time::timeout(cx.now(), limits.tcp_idle, stream.read_exact(&mut len))
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(_)) => break,
            Err(_) => {
                shared.reach(Bound::DnsTcpIdle);
                break;
            }
        }
        let len = usize::from(u16::from_be_bytes(len));
        if len > dns::MAX_QUERY {
            add(&c.malformed);
            shared.reach(Bound::DnsQueryBytes);
            break;
        }
        let mut msg = vec![0_u8; len];
        match asupersync::time::timeout(cx.now(), limits.tcp_read, stream.read_exact(&mut msg))
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(_)) => break,
            Err(_) => {
                shared.reach(Bound::DnsTcpRead);
                break;
            }
        }
        served += 1;
        let Some(reply) = answer(shared, dns, &msg, peer, Transport::Tcp).await else {
            break;
        };
        let mut framed = u16::try_from(reply.len())
            .unwrap_or(0)
            .to_be_bytes()
            .to_vec();
        framed.extend_from_slice(&reply);
        let sent = asupersync::time::timeout(cx.now(), WRITE_TIMEOUT, async {
            stream.write_all(&framed).await?;
            stream.flush().await
        })
        .await;
        match sent {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return,
            Err(_) => {
                shared.reach(Bound::WriteTimeout);
                return;
            }
        }
    }
    let shut = asupersync::time::timeout(
        cx.now(),
        WRITE_TIMEOUT,
        asupersync::io::AsyncWriteExt::shutdown(&mut stream),
    )
    .await;
    if shut.is_err() {
        shared.reach(Bound::WriteTimeout);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rate_bounds_count_per_source_and_in_all() {
        let rate = Rate::new(3, 5);
        let a: IpAddr = "192.0.2.1".parse().expect("ip");
        let b: IpAddr = "192.0.2.2".parse().expect("ip");
        let got: Vec<Admit> = (0..4).map(|_| rate.admit_at(a, 0)).collect();
        assert_eq!(got, [Admit::Yes, Admit::Yes, Admit::Yes, Admit::Source]);
        let got: Vec<Admit> = (0..3).map(|_| rate.admit_at(b, 0)).collect();
        assert_eq!(got, [Admit::Yes, Admit::Yes, Admit::Global]);
        // A new second starts over.
        assert_eq!(rate.admit_at(a, 1), Admit::Yes);
        // One IPv6 /64 is one source; a mapped IPv4 address is its IPv4.
        let rate = Rate::new(2, 100);
        for (ip, want) in [
            ("2001:db8:1:2::1", Admit::Yes),
            ("2001:db8:1:2:ffff::9", Admit::Yes),
            ("2001:db8:1:2::3", Admit::Source),
            ("2001:db8:1:3::1", Admit::Yes),
            ("192.0.2.9", Admit::Yes),
            ("::ffff:192.0.2.9", Admit::Yes),
            ("192.0.2.9", Admit::Source),
        ] {
            assert_eq!(rate.admit_at(ip.parse().expect("ip"), 0), want, "{ip}");
        }
    }
}
