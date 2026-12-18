//! Pool keyed by scheme, host, port, address, proxy and TLS settings; a pooled
//! connection serves only the address and name it was checked for.
//!
//! A [`PoolKey`] holds everything the connection was admitted and set up for:
//! scheme, canonical wire host (name or address), port, the exact socket
//! address the gate allowed, the pass destination that allowed it, and the TLS
//! parameters (configuration identity and whether verification failures are
//! let through). The connector looks a connection up only after it has
//! resolved and admitted the target again for this request, and only under the
//! key of an address that was just admitted, so a pooled connection is never
//! handed to a request whose admission would differ (plan 9.5, step 4).
//!
//! Bounds: at most [`PoolLimits::per_key`] idle connections per key and
//! [`PoolLimits::total`] overall; past either, the oldest idle connection is
//! closed. Idle connections older than [`PoolLimits::idle_timeout`], by the
//! engine's clock, are closed when the pool is next touched.
//!
//! [`Pool::drop_host`] closes every idle connection for a name or an address:
//! the method a narrowing pass edit (M2, bn-5kc) calls. [`Pool::flush`] and
//! [`Pool::flush_where`] are for the gate when the pass changes.
//!
//! Upstream proxies (plan 6.3, bn-24i0): the proxy address a tunnel goes
//! through is part of the key ([`PoolKey::proxy`]).
//!
//! # Retrying on a fresh connection
//!
//! A pooled connection the server has already closed can fail on its first
//! write. [`may_retry_on_fresh`] says when the proxy loop (bn-2g9) may then
//! send the request again on a new connection, which goes through resolve and
//! the gate again: only for a reused connection, and only if nothing of the
//! request reached the socket, or the method is idempotent (RFC 9110 9.2.2)
//! and no request body byte was consumed from the client.
//!
//! Owner: bn-3as.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use asupersync::io::{AsyncRead, ReadBuf};
use teapot_core::flow::connection::Scheme;
use teapot_core::names::canonical::{CanonicalName, WireHost};

use crate::clock::SharedClock;

/// Default idle connections kept per key.
pub const DEFAULT_PER_KEY: usize = 8;
/// Default idle connections kept overall.
pub const DEFAULT_TOTAL: usize = 256;
/// Default time an idle connection is kept.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// TLS parameters a pooled connection was set up with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TlsParams {
    /// The upstream TLS configuration's identity
    /// (`crate::tls::client_config::UpstreamTls::id`).
    pub config: u64,
    /// A failed verification was let through.
    pub insecure: bool,
}

/// What a pooled connection was checked and set up for. Equal keys mean the
/// same admission.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PoolKey {
    /// The scheme.
    pub scheme: Scheme,
    /// The canonical wire host: the TLS server name and the `Host` it serves.
    pub host: WireHost,
    /// The target port.
    pub port: u16,
    /// The exact socket address the gate allowed and the connection went to.
    pub addr: SocketAddr,
    /// The pass destination that allowed it.
    pub destination: Option<String>,
    /// TLS parameters; `None` for plain HTTP.
    pub tls: Option<TlsParams>,
    /// Exact authority offered for an HTTP/2 exchange. HTTP/1-only calls
    /// cannot take an HTTP/2 connection, and HTTP/2 never coalesces names.
    pub h2_authority: Option<String>,
    /// bn-24i0: the upstream proxy the tunnel goes through (upstream mode,
    /// `super::proxy`); `None` for a direct connection. A tunnel serves only
    /// the target it was opened for (`addr` above, the address named in
    /// `CONNECT`), so two targets through one proxy are two keys.
    pub proxy: Option<ProxyHop>,
    /// bn-3a3c: the sandbox-gate lane the connection was opened in; only
    /// callers in the same lane reuse it (`crate::browser::gate::Lane`).
    pub lane: crate::browser::gate::Lane,
}

impl PoolKey {
    /// bn-inr9: the TLS ALPN offer of the `ClientHello` a connection under
    /// this key made on `backend`; `None` without TLS. The native handshake
    /// offers `h2` exactly when the key names an HTTP/2 authority (the same
    /// fact `connector` builds its TLS config from). For the impersonation
    /// backend this is `http/1.1`; its connection reports the offer its
    /// transaction makes (bn-2xtfq, `Connected::alpn_offer`).
    #[must_use]
    pub fn alpn_offer(
        &self,
        backend: teapot_core::flow::connection::UpstreamBackend,
    ) -> Option<teapot_core::session::AlpnOffer> {
        self.tls.as_ref()?;
        Some(
            if backend == teapot_core::flow::connection::UpstreamBackend::Native
                && self.h2_authority.is_some()
            {
                teapot_core::session::AlpnOffer::H2Http1
            } else {
                teapot_core::session::AlpnOffer::Http1
            },
        )
    }
}

/// bn-24i0: the proxy hop of a pooled tunnel.
///
/// The proxy address it goes through and the proxy's name, as the gate
/// judged them, so a narrowing pass edit judges them again
/// (`crate::gate::Gate::pool_key_allowed`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProxyHop {
    /// The proxy address the tunnel was opened through.
    pub addr: SocketAddr,
    /// The proxy's name, when it was given by name.
    pub name: Option<CanonicalName>,
}

impl PoolKey {
    /// True when this key's connection is for `host`: the name, or the
    /// address (as the target or as the address connected to).
    #[must_use]
    pub fn concerns(&self, host: &HostMatch) -> bool {
        match host {
            HostMatch::Name(name) => matches!(&self.host, WireHost::Name(n) if n == name),
            HostMatch::Address(ip) => {
                let ip = ip.to_canonical();
                self.addr.ip() == ip
                    || matches!(&self.host, WireHost::Address(a) if a.to_canonical() == ip)
                    || self
                        .proxy
                        .as_ref()
                        .is_some_and(|p| p.addr.ip().to_canonical() == ip)
            }
        }
    }
}

/// A name or an address whose pooled connections are to be dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostMatch {
    /// Connections made for this wire name.
    Name(CanonicalName),
    /// Connections to, or for the literal, this address.
    Address(IpAddr),
}

/// Pool bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolLimits {
    /// Idle connections kept per key (0 turns pooling off).
    pub per_key: usize,
    /// Idle connections kept overall.
    pub total: usize,
    /// How long an idle connection is kept.
    pub idle_timeout: Duration,
}

impl Default for PoolLimits {
    fn default() -> Self {
        Self {
            per_key: DEFAULT_PER_KEY,
            total: DEFAULT_TOTAL,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        }
    }
}

/// An idle connection taken from the pool.
#[derive(Debug)]
pub struct Idle<S, M> {
    /// The stream.
    pub stream: S,
    /// What was recorded when it was made (for the connector: its TLS facts).
    pub meta: M,
    /// How long it sat in the pool.
    pub idle_for: Duration,
}

struct Entry<S, M> {
    stream: S,
    meta: M,
    since: Duration,
    seq: u64,
}

struct State<S, M> {
    /// Iterated in hash order, which varies between runs (`RandomState`,
    /// and `TlsParams::config` comes from a process-wide counter), so every
    /// path that closes several connections closes them in `seq` order
    /// instead: the close order reaches the wire (bn-1fe's seed loop).
    by_key: HashMap<PoolKey, VecDeque<Entry<S, M>>>,
    total: usize,
    seq: u64,
}

impl<S, M> Drop for State<S, M> {
    fn drop(&mut self) {
        close_in_order(
            self.by_key
                .drain()
                .flat_map(|(_, entries)| entries)
                .collect(),
        );
    }
}

/// Closes `entries` oldest first (by `seq`), not in hash order.
fn close_in_order<S, M>(mut entries: Vec<Entry<S, M>>) {
    entries.sort_by_key(|e| e.seq);
    for entry in entries {
        drop(entry);
    }
}

/// Idle upstream connections (see the module docs). `S` is the stream, `M`
/// what the pool keeps beside it.
pub struct Pool<S, M> {
    clock: SharedClock,
    limits: PoolLimits,
    state: Mutex<State<S, M>>,
}

impl<S, M> std::fmt::Debug for Pool<S, M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pool")
            .field("limits", &self.limits)
            .field("idle", &self.len())
            .finish_non_exhaustive()
    }
}

impl<S, M> Pool<S, M> {
    /// An empty pool whose idle expiry follows `clock`.
    #[must_use]
    pub fn new(clock: SharedClock, limits: PoolLimits) -> Self {
        Self {
            clock,
            limits,
            state: Mutex::new(State {
                by_key: HashMap::new(),
                total: 0,
                seq: 0,
            }),
        }
    }

    /// The bounds.
    #[must_use]
    pub const fn limits(&self) -> PoolLimits {
        self.limits
    }

    fn lock(&self) -> MutexGuard<'_, State<S, M>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Removes the entries `drop_it` selects and returns how many. Streams
    /// are dropped after the lock is released.
    fn remove_where(&self, mut drop_it: impl FnMut(&PoolKey, &Entry<S, M>) -> bool) -> usize {
        let mut dropped = Vec::new();
        {
            let mut state = self.lock();
            let mut removed = 0;
            state.by_key.retain(|key, entries| {
                let before = entries.len();
                let mut kept = VecDeque::with_capacity(before);
                for entry in entries.drain(..) {
                    if drop_it(key, &entry) {
                        dropped.push(entry);
                    } else {
                        kept.push_back(entry);
                    }
                }
                removed += before - kept.len();
                *entries = kept;
                !entries.is_empty()
            });
            state.total -= removed;
        }
        let n = dropped.len();
        close_in_order(dropped);
        n
    }

    /// Closes idle connections past the idle timeout; returns how many.
    pub fn expire(&self) -> usize {
        let now = self.clock.monotonic();
        let limit = self.limits.idle_timeout;
        self.remove_where(|_, e| now.saturating_sub(e.since) >= limit)
    }

    /// Puts a connection back for reuse under `key`. Returns false when
    /// pooling is off and the connection was closed.
    pub fn put(&self, key: PoolKey, stream: S, meta: M) -> bool {
        self.expire();
        self.put_live(key, stream, meta)
    }

    /// Retains a connection whose owner manages its own idle timeout.
    pub(crate) fn put_live(&self, key: PoolKey, stream: S, meta: M) -> bool {
        if self.limits.per_key == 0 || self.limits.total == 0 {
            return false;
        }
        let since = self.clock.monotonic();
        let mut evicted = Vec::new();
        {
            let mut state = self.lock();
            state.seq += 1;
            let seq = state.seq;
            let entries = state.by_key.entry(key).or_default();
            entries.push_back(Entry {
                stream,
                meta,
                since,
                seq,
            });
            let mut removed = 0;
            while entries.len() > self.limits.per_key {
                if let Some(old) = entries.pop_front() {
                    evicted.push(old);
                    removed += 1;
                }
            }
            state.total = state.total + 1 - removed;
            while state.total > self.limits.total {
                let oldest = state
                    .by_key
                    .iter()
                    .filter_map(|(k, v)| v.front().map(|e| (e.seq, k.clone())))
                    .min_by_key(|(seq, _)| *seq)
                    .map(|(_, k)| k);
                let Some(oldest) = oldest else { break };
                if let Some(entries) = state.by_key.get_mut(&oldest) {
                    if let Some(old) = entries.pop_front() {
                        evicted.push(old);
                    }
                    if entries.is_empty() {
                        state.by_key.remove(&oldest);
                    }
                }
                state.total -= 1;
            }
            drop(state);
        }
        drop(evicted);
        true
    }

    /// Clone a multiplexed connection whose owner manages its idle timeout.
    /// The predicate inspects only immediate handle state.
    pub(crate) fn shared(&self, key: &PoolKey, usable: impl Fn(&S) -> bool) -> Option<(S, M)>
    where
        S: Clone,
        M: Clone,
    {
        let state = self.lock();
        let entry = state
            .by_key
            .get(key)?
            .iter()
            .rev()
            .find(|entry| usable(&entry.stream))?;
        let pair = (entry.stream.clone(), entry.meta.clone());
        drop(state);
        Some(pair)
    }

    /// Takes the most recently returned connection for `key` that is still
    /// usable. Expired ones are closed first. With `S: AsyncRead`, use
    /// [`Pool::take_live`], which also closes connections the server has
    /// closed.
    pub fn take(&self, key: &PoolKey) -> Option<Idle<S, M>> {
        self.take_checked(key, |_| true)
    }

    fn take_checked(
        &self,
        key: &PoolKey,
        mut alive: impl FnMut(&mut S) -> bool,
    ) -> Option<Idle<S, M>> {
        self.expire();
        let now = self.clock.monotonic();
        let mut dead = Vec::new();
        let found = {
            let mut state = self.lock();
            let mut found = None;
            let mut removed = 0;
            if let Some(entries) = state.by_key.get_mut(key) {
                while let Some(mut entry) = entries.pop_back() {
                    removed += 1;
                    if alive(&mut entry.stream) {
                        found = Some(Idle {
                            idle_for: now.saturating_sub(entry.since),
                            stream: entry.stream,
                            meta: entry.meta,
                        });
                        break;
                    }
                    dead.push(entry);
                }
                if entries.is_empty() {
                    state.by_key.remove(key);
                }
            }
            state.total -= removed;
            found
        };
        drop(dead);
        found
    }

    /// Closes every idle connection; returns how many.
    pub fn flush(&self) -> usize {
        self.remove_where(|_, _| true)
    }

    /// Closes every idle connection whose key `pred` selects; returns how
    /// many.
    pub fn flush_where(&self, mut pred: impl FnMut(&PoolKey) -> bool) -> usize {
        self.remove_where(|key, _| pred(key))
    }

    /// Closes every idle connection for `host` (a name, or an address as
    /// target or as the address connected to); returns how many. The next
    /// request to it opens a new connection through the gate.
    pub fn drop_host(&self, host: &HostMatch) -> usize {
        self.flush_where(|key| key.concerns(host))
    }

    /// Idle connections held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().total
    }

    /// True when no connection is idle.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Idle connections held under `key`.
    #[must_use]
    pub fn len_for(&self, key: &PoolKey) -> usize {
        self.lock().by_key.get(key).map_or(0, VecDeque::len)
    }
}

impl<S: AsyncRead + Unpin, M> Pool<S, M> {
    /// As [`Pool::take`], and closes connections the server has closed or
    /// sent unasked bytes on (checked with one read poll that does not wait).
    pub fn take_live(&self, key: &PoolKey) -> Option<Idle<S, M>> {
        self.take_checked(key, is_idle_and_open)
    }
}

/// True when an idle stream has nothing to read and is not closed: one read
/// poll with a waker that does nothing. End of stream, an error or unasked
/// data all make the connection unusable.
pub fn is_idle_and_open<S: AsyncRead + Unpin>(stream: &mut S) -> bool {
    let mut task = Context::from_waker(Waker::noop());
    let mut byte = [0_u8; 1];
    let mut buf = ReadBuf::new(&mut byte);
    matches!(
        Pin::new(stream).poll_read(&mut task, &mut buf),
        Poll::Pending
    )
}

/// What the proxy loop knows when a write to a reused connection failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryCheck {
    /// The connection came from the pool.
    pub reused: bool,
    /// Bytes of the request already written to the upstream.
    pub bytes_written: u64,
    /// The method is idempotent ([`is_idempotent`]).
    pub idempotent: bool,
    /// Request body bytes already read from the client.
    pub body_consumed: u64,
}

/// True when the request may be sent again on a fresh connection (see the
/// module docs). The fresh connection is resolved and admitted again.
#[must_use]
pub const fn may_retry_on_fresh(check: RetryCheck) -> bool {
    check.reused && (check.bytes_written == 0 || (check.idempotent && check.body_consumed == 0))
}

/// RFC 9110 9.2.2: `GET`, `HEAD`, `OPTIONS`, `TRACE`, `PUT`, `DELETE`.
/// Methods are case-sensitive.
#[must_use]
pub const fn is_idempotent(method: &[u8]) -> bool {
    matches!(
        method,
        b"GET" | b"HEAD" | b"OPTIONS" | b"TRACE" | b"PUT" | b"DELETE"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_only_when_nothing_reached_the_server_or_safe_and_bodyless() {
        let base = RetryCheck {
            reused: true,
            bytes_written: 0,
            idempotent: false,
            body_consumed: 0,
        };
        assert!(may_retry_on_fresh(base));
        assert!(!may_retry_on_fresh(RetryCheck {
            reused: false,
            ..base
        }));
        let sent = RetryCheck {
            bytes_written: 10,
            ..base
        };
        assert!(!may_retry_on_fresh(sent), "a POST that was partly sent");
        assert!(may_retry_on_fresh(RetryCheck {
            idempotent: true,
            ..sent
        }));
        assert!(!may_retry_on_fresh(RetryCheck {
            idempotent: true,
            body_consumed: 1,
            ..sent
        }));
    }

    #[test]
    fn idempotent_methods() {
        for m in ["GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"] {
            assert!(is_idempotent(m.as_bytes()), "{m}");
        }
        for m in ["POST", "PATCH", "CONNECT", "get"] {
            assert!(!is_idempotent(m.as_bytes()), "{m}");
        }
    }
}
