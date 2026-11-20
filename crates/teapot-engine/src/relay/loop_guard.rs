//! A target that is one of teapot's own listeners is refused, except the setup
//! page.
//!
//! A request aimed at the proxy itself (directly, through a name that
//! resolves to it, or through a `map-remote` rule in M2) would make teapot
//! dial itself and relay its own traffic in a loop. [`LoopGuard`] sits in
//! front of the gate as the connector's `Admit`: every candidate address is
//! compared with the listeners before the gate is asked, so the check covers
//! IP literals and resolved names alike, and nothing is dialled. A refusal
//! has the code [`LOOP_DETECTED`] and reaches the client as the usual `403`
//! (`super::local_reply`).
//!
//! A listener bound to an unspecified address (`0.0.0.0`, `::`) owns its
//! port on every local address; one bound to loopback owns it on loopback
//! only. Addresses compare in canonical form (an IPv4-mapped IPv6 address is
//! its IPv4 address).
//!
//! The listeners are an [`OwnListeners`] set shared by the connector's guard
//! and every connection context: a listener the engine opens later (the
//! browser's own, bn-2bfz) joins it for as long as it runs, so a request on
//! any listener to any other is refused too.
//!
//! The setup page (`http://teapot.invalid/`, bn-ra2) is answered locally
//! before any dial, so it never reaches this check (`crate::setup_page`, called
//! from `http1`).
//!
//! Owner: bn-2g9.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, PoisonError, RwLock};

use crate::upstream::gate_hook::{Admission, Admit, Candidate};

/// The refusal code for a request aimed at teapot itself.
pub const LOOP_DETECTED: &str = "loop-detected";

/// The fix named in a loop refusal.
pub const LOOP_FIX: &str = "send the request to the target, not to teapot's own listener (the setup page is http://teapot.invalid/)";

/// True when `addr` reaches one of `listeners` (module docs).
#[must_use]
pub fn is_own_listener(addr: SocketAddr, listeners: &[SocketAddr]) -> bool {
    let ip = addr.ip().to_canonical();
    listeners.iter().any(|listener| {
        if listener.port() != addr.port() {
            return false;
        }
        let own = listener.ip().to_canonical();
        own == ip || (own.is_unspecified() && is_local(ip))
    })
}

/// Loopback or unspecified: the addresses an unspecified bind surely owns.
/// The host's other interface addresses are not known here, so a request to
/// one of them on the port of an unspecified bind is not caught (M1 binds
/// loopback unless `config.toml` says otherwise).
const fn is_local(ip: IpAddr) -> bool {
    ip.is_loopback() || ip.is_unspecified()
}

/// teapot's own listeners, shared: clones see the same set. A listener
/// opened while the engine runs joins with [`OwnListeners::join`] and leaves
/// when the returned [`Joined`] is dropped.
#[derive(Debug, Clone, Default)]
pub struct OwnListeners(Arc<RwLock<Vec<SocketAddr>>>);

impl OwnListeners {
    /// The set holding `listeners`.
    #[must_use]
    pub fn new(listeners: Vec<SocketAddr>) -> Self {
        Self(Arc::new(RwLock::new(listeners)))
    }

    /// True when `addr` reaches one of the listeners ([`is_own_listener`]).
    #[must_use]
    pub fn contains(&self, addr: SocketAddr) -> bool {
        is_own_listener(addr, &self.0.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// The listeners now.
    #[must_use]
    pub fn snapshot(&self) -> Vec<SocketAddr> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Adds `addr` until the returned value is dropped.
    #[must_use = "the listener leaves the set when this is dropped"]
    pub fn join(&self, addr: SocketAddr) -> Joined {
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(addr);
        Joined {
            set: self.clone(),
            addr,
        }
    }
}

impl From<Vec<SocketAddr>> for OwnListeners {
    fn from(listeners: Vec<SocketAddr>) -> Self {
        Self::new(listeners)
    }
}

/// A listener's place in an [`OwnListeners`] set; leaves it on drop.
#[derive(Debug)]
pub struct Joined {
    set: OwnListeners,
    addr: SocketAddr,
}

impl Drop for Joined {
    fn drop(&mut self) {
        let mut all = self.set.0.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(i) = all.iter().position(|a| *a == self.addr) {
            all.remove(i);
        }
    }
}

/// The connector's `Admit`: refuses teapot's own listeners, then asks `inner`.
pub struct LoopGuard {
    inner: Arc<dyn Admit>,
    listeners: OwnListeners,
}

impl LoopGuard {
    /// A guard for `listeners` in front of `inner` (the gate).
    #[must_use]
    pub fn new(inner: Arc<dyn Admit>, listeners: impl Into<OwnListeners>) -> Self {
        Self {
            inner,
            listeners: listeners.into(),
        }
    }

    /// The listeners guarded.
    #[must_use]
    pub fn listeners(&self) -> Vec<SocketAddr> {
        self.listeners.snapshot()
    }
}

impl std::fmt::Debug for LoopGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoopGuard")
            .field("listeners", &self.listeners)
            .finish_non_exhaustive()
    }
}

impl Admit for LoopGuard {
    fn admit(&self, candidate: &Candidate<'_>) -> Admission {
        if self.listeners.contains(candidate.addr) {
            return Admission::Refuse {
                code: LOOP_DETECTED.to_owned(),
                message: format!(
                    "{} is teapot's own listener; a request to it would loop; fix: {LOOP_FIX}",
                    candidate.addr
                ),
            };
        }
        self.inner.admit(candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream::gate_hook::CandidateSource;

    fn sock(s: &str) -> SocketAddr {
        s.parse().expect("addr")
    }

    #[test]
    fn own_listeners_match_by_address_and_port() {
        let loopback = [sock("127.0.0.1:8080")];
        assert!(is_own_listener(sock("127.0.0.1:8080"), &loopback));
        assert!(is_own_listener(sock("[::ffff:127.0.0.1]:8080"), &loopback));
        assert!(!is_own_listener(sock("127.0.0.1:8081"), &loopback));
        assert!(!is_own_listener(sock("127.0.0.2:8080"), &loopback));
        assert!(!is_own_listener(sock("192.0.2.1:8080"), &loopback));
        let any = [sock("0.0.0.0:8080")];
        assert!(is_own_listener(sock("127.0.0.5:8080"), &any));
        assert!(is_own_listener(sock("[::1]:8080"), &any));
        assert!(!is_own_listener(sock("[::1]:8081"), &any));
    }

    #[test]
    fn the_guard_refuses_before_the_gate_is_asked() {
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        let inner: Arc<dyn Admit> = Arc::new(move |_: &Candidate<'_>| {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Admission::Allow { destination: None }
        });
        let guard = LoopGuard::new(inner, vec![sock("127.0.0.1:8080")]);
        let candidate = |addr| Candidate {
            addr,
            name: None,
            source: CandidateSource::Literal,
            request: None,
        };
        let Admission::Refuse { code, message } = guard.admit(&candidate(sock("127.0.0.1:8080")))
        else {
            panic!("not refused");
        };
        assert_eq!(code, LOOP_DETECTED);
        assert!(message.contains("127.0.0.1:8080"), "{message}");
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(guard.admit(&candidate(sock("192.0.2.1:80"))).is_allowed());
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn a_listener_that_joins_is_guarded_until_it_leaves() {
        let set = OwnListeners::new(vec![sock("127.0.0.1:8080")]);
        let inner: Arc<dyn Admit> =
            Arc::new(|_: &Candidate<'_>| Admission::Allow { destination: None });
        let guard = LoopGuard::new(inner, set.clone());
        let candidate = Candidate {
            addr: sock("127.0.0.1:9000"),
            name: None,
            source: CandidateSource::Literal,
            request: None,
        };
        assert!(guard.admit(&candidate).is_allowed());
        let joined = set.join(sock("127.0.0.1:9000"));
        assert!(!guard.admit(&candidate).is_allowed());
        assert_eq!(guard.listeners().len(), 2);
        drop(joined);
        assert!(guard.admit(&candidate).is_allowed());
        assert_eq!(set.snapshot(), [sock("127.0.0.1:8080")]);
    }
}
