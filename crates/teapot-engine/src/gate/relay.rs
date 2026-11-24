//! Relay policy: untouched client requests follow `pass.relay`; anything else is
//! originated and always bound; forced to block under `--enforce`.
//!
//! Plan 9.5, "What is bound": originated traffic (replay, `requests send`,
//! scan, fuzz, every job, and any relayed request teapot edited) is always
//! held to the pass. Traffic relayed unchanged for the operator's own browser
//! follows `pass.relay`: by default an address the pass does not list at all
//! is relayed and tagged `off-pass`; with `block` it is refused with a local
//! 403 that names the address. Under playpen (`--enforce`) the policy is
//! `block` whatever the config says, so the kernel's drop counter stays
//! meaningful.
//!
//! What `allow` does not loosen: an address the pass lists is checked in
//! full for relayed traffic too (window, port, names: "Relayed browser
//! traffic is held to the same rule"), and an IPv6 form that carries an IPv4
//! address is refused, since it could be a listed IPv4 host reached through a
//! tunnel.
//!
//! Units (decided 2026-11-19, D1): relayed traffic inside the pass needs the
//! pass check but spends no unit. Originated traffic spends one `requests`
//! unit per request.
//! M2 (bn-ppz, the allocator): spending for [`Provenance::Originated`] goes
//! here; the gate only decides.
//!
//! Owner: bn-3e1.

use serde::Serialize;
use teapot_store::config::pass::Relay;

/// Where a request came from: the flow model's provenance (plan 6.5). The
/// pipeline gives `FlowProvenance::policy()`: relayed only when a client
/// sent it on the main listener and no stage changed it.
pub use teapot_core::flow::Provenance;

/// The relay policy in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RelayPolicy {
    /// Relay unlisted addresses, tagged `off-pass`.
    Allow,
    /// Refuse unlisted addresses.
    Block,
}

impl RelayPolicy {
    /// The policy for `configured` (`pass.relay`), forced to
    /// [`RelayPolicy::Block`] when `enforced` (`--enforce`).
    #[must_use]
    pub const fn effective(configured: Relay, enforced: bool) -> Self {
        match (configured, enforced) {
            (_, true) | (Relay::Block, false) => Self::Block,
            (Relay::Allow, false) => Self::Allow,
        }
    }

    /// The stable spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Block => "block",
        }
    }

    /// True when `provenance` traffic to an address no destination lists
    /// may be relayed off-pass.
    #[must_use]
    pub const fn lets_off_pass(self, provenance: Provenance) -> bool {
        matches!((self, provenance), (Self::Allow, Provenance::Relayed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforcement_forces_block() {
        assert_eq!(
            RelayPolicy::effective(Relay::Allow, false),
            RelayPolicy::Allow
        );
        assert_eq!(
            RelayPolicy::effective(Relay::Allow, true),
            RelayPolicy::Block
        );
        assert_eq!(
            RelayPolicy::effective(Relay::Block, false),
            RelayPolicy::Block
        );
        assert_eq!(
            RelayPolicy::effective(Relay::Block, true),
            RelayPolicy::Block
        );
    }

    #[test]
    fn only_relayed_traffic_under_allow_goes_off_pass() {
        assert!(RelayPolicy::Allow.lets_off_pass(Provenance::Relayed));
        assert!(!RelayPolicy::Allow.lets_off_pass(Provenance::Originated));
        assert!(!RelayPolicy::Allow.lets_off_pass(Provenance::Clearance));
        assert!(!RelayPolicy::Allow.lets_off_pass(Provenance::ClearanceSent));
        assert!(!RelayPolicy::Block.lets_off_pass(Provenance::Relayed));
        assert!(!RelayPolicy::Block.lets_off_pass(Provenance::Originated));
    }
}
