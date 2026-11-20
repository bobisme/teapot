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
//! The setup page (`http://teapot.invalid/`, bn-ra2) is answered locally
//! before any dial, so it never reaches this check: `// bn-ra2` adds its
//! stage in front of the gate.
//!
//! Owner: bn-2g9.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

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

/// The connector's `Admit`: refuses teapot's own listeners, then asks `inner`.
pub struct LoopGuard {
    inner: Arc<dyn Admit>,
    listeners: Vec<SocketAddr>,
}

impl LoopGuard {
    /// A guard for `listeners` in front of `inner` (the gate).
    #[must_use]
    pub fn new(inner: Arc<dyn Admit>, listeners: Vec<SocketAddr>) -> Self {
        Self { inner, listeners }
    }

    /// The listeners guarded.
    #[must_use]
    pub fn listeners(&self) -> &[SocketAddr] {
        &self.listeners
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
        if is_own_listener(candidate.addr, &self.listeners) {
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
}
