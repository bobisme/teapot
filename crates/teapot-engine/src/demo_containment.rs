//! Immutable loopback-only egress for the bundled demo.
//!
//! The ordinary proxy is intentionally unbound when no pass is attached, and
//! untouched relayed traffic is not constrained by scope.  The demo therefore
//! cannot use either mechanism as its containment boundary.  Instead it starts
//! the engine with [`DemoEgressPolicy::loopback_only`].  The value is copied
//! into every connector at start-up and has no runtime setter or configuration
//! key.
//!
//! Connectors ask the policy twice: once for every final socket candidate after
//! resolution, so mixed answers can retain only loopback addresses and record
//! every refusal; and again immediately before native TCP dial, so no backend
//! may turn a checked target into an unchecked connection.  Address checks use
//! the canonical IP form, matching the connector's DNS-rebinding boundary.

use std::fmt;
use std::net::SocketAddr;

/// Stable refusal code recorded before a demo connection is attempted.
pub const REFUSAL_CODE: &str = "demo-loopback-only";

/// The engine's demo-only outbound policy.
///
/// The default preserves ordinary proxy behaviour.  Only
/// [`DemoEgressPolicy::loopback_only`] enables the demo boundary.  The type has
/// no method that weakens an enabled value; an engine consumes it at start and
/// keeps its copy for the process lifetime.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DemoEgressPolicy {
    loopback_only: bool,
}

impl DemoEgressPolicy {
    /// The ordinary engine policy: no additional demo boundary.
    #[must_use]
    pub const fn unrestricted() -> Self {
        Self {
            loopback_only: false,
        }
    }

    /// An immutable loopback-only policy for `teapot demo`.
    #[must_use]
    pub const fn loopback_only() -> Self {
        Self {
            loopback_only: true,
        }
    }

    /// Whether this is the demo's loopback-only boundary.
    #[must_use]
    pub const fn is_loopback_only(self) -> bool {
        self.loopback_only
    }

    /// Checks a resolved, canonical socket candidate.
    ///
    /// # Errors
    ///
    /// [`DemoEgressRefusal`] when the demo policy is enabled and `addr` is not
    /// loopback.
    pub const fn check_resolved(self, addr: SocketAddr) -> Result<(), DemoEgressRefusal> {
        self.check(addr)
    }

    /// Rechecks the exact socket address immediately before a native dial.
    ///
    /// # Errors
    ///
    /// [`DemoEgressRefusal`] when the demo policy is enabled and `addr` is not
    /// loopback.
    pub const fn check_before_dial(self, addr: SocketAddr) -> Result<(), DemoEgressRefusal> {
        self.check(addr)
    }

    const fn check(self, addr: SocketAddr) -> Result<(), DemoEgressRefusal> {
        if !self.loopback_only || addr.ip().to_canonical().is_loopback() {
            Ok(())
        } else {
            Err(DemoEgressRefusal { addr })
        }
    }
}

/// A non-loopback address refused by the demo boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DemoEgressRefusal {
    addr: SocketAddr,
}

impl DemoEgressRefusal {
    /// The refused final socket address.
    #[must_use]
    pub const fn addr(self) -> SocketAddr {
        self.addr
    }

    /// Stable code for flow/connect records.
    #[must_use]
    pub const fn code(self) -> &'static str {
        REFUSAL_CODE
    }

    /// One-line operator-facing explanation.
    #[must_use]
    pub fn message(self) -> String {
        self.to_string()
    }
}

impl fmt::Display for DemoEgressRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "demo containment refused {addr}: the final socket address is not loopback",
            addr = self.addr
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("socket address")
    }

    #[test]
    fn ordinary_engines_remain_unrestricted() {
        let policy = DemoEgressPolicy::default();
        assert!(!policy.is_loopback_only());
        for target in [
            "192.0.2.4:80",
            "[2001:db8::4]:443",
            "127.0.0.1:8080",
            "[::1]:8080",
        ] {
            assert!(policy.check_resolved(addr(target)).is_ok(), "{target}");
            assert!(policy.check_before_dial(addr(target)).is_ok(), "{target}");
        }
    }

    #[test]
    fn demo_allows_only_ipv4_and_ipv6_loopback_at_both_checks() {
        let policy = DemoEgressPolicy::loopback_only();
        assert!(policy.is_loopback_only());
        for target in [
            "127.0.0.1:80",
            "127.255.2.3:443",
            "[::1]:8080",
            "[::ffff:127.0.0.1]:80",
        ] {
            assert!(policy.check_resolved(addr(target)).is_ok(), "{target}");
            assert!(policy.check_before_dial(addr(target)).is_ok(), "{target}");
        }
        for target in [
            "0.0.0.0:80",
            "192.0.2.4:80",
            "[::]:80",
            "[2001:db8::4]:443",
            "[::ffff:192.0.2.4]:80",
        ] {
            let resolved = policy.check_resolved(addr(target)).expect_err(target);
            let final_check = policy.check_before_dial(addr(target)).expect_err(target);
            assert_eq!(resolved, final_check);
            assert_eq!(resolved.code(), REFUSAL_CODE);
            assert!(resolved.message().contains(&resolved.addr().to_string()));
        }
    }
}
