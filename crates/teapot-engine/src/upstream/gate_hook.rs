//! The callback the connector asks before connecting: candidate addresses in, an
//! allowed address (or a refusal) out.
//!
//! The connector hands the gate every candidate socket address of a target,
//! one at a time, with the wire name it was resolved from (none for an IP
//! literal) and where the address came from. It dials only addresses the gate
//! allowed, and exactly those (plan 9.5, "The gate", steps 2 to 5). The gate
//! sees the address in canonical form: an IPv4-mapped IPv6 answer
//! (`::ffff:192.0.2.1`) is handed over as `192.0.2.1`.
//!
//! [`Admit::admit`] is synchronous: hallpass's `Pass::permits_named` is a
//! plain function, and a check must not wait on the network. There is no
//! allow-everything implementation in this crate; a test writes its own.
//!
//! Owner: bn-3as (interface). Implemented by bn-3e1 in `gate`.

use std::fmt;
use std::net::SocketAddr;

use teapot_core::names::canonical::CanonicalName;

use super::resolve::Source;
use crate::gate::decide::Permit;

/// Where a candidate address came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CandidateSource {
    /// The target was an IP literal; nothing was resolved.
    Literal,
    /// A name pinned in the project (`[hosts]`).
    Pinned,
    /// The system resolver (or the lab's scripted resolver).
    System,
}

impl From<Source> for CandidateSource {
    fn from(source: Source) -> Self {
        match source {
            Source::Pinned => Self::Pinned,
            Source::System => Self::System,
        }
    }
}

impl fmt::Display for CandidateSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Literal => "IP literal",
            Self::Pinned => "pinned name",
            Self::System => "system resolver",
        })
    }
}

/// One address the connector would connect to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate<'a> {
    /// The address and port, canonical (IPv4-mapped IPv6 unmapped). This is
    /// the exact socket address that is dialled if allowed.
    pub addr: SocketAddr,
    /// The canonical wire name the address was resolved from; `None` for an
    /// IP literal, which carries no name.
    pub name: Option<&'a CanonicalName>,
    /// Where the address came from.
    pub source: CandidateSource,
    /// The request this connect is for, as the gate's request-level check
    /// passed it (every wire name of the request, and its provenance), when
    /// the caller used `Connector::connect_for`. `None` from
    /// `Connector::connect`: the gate then treats the connect as originated
    /// traffic carrying only `name` (bn-3e1).
    pub request: Option<&'a Permit>,
}

/// The gate's answer for one candidate.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Admission {
    /// Connect to this address.
    Allow {
        /// The pass destination that allowed it (its label), when a pass is
        /// in force. Recorded on the pooled connection, so a later narrowing
        /// edit (M2, bn-5kc) can drop exactly the connections it allowed.
        destination: Option<String>,
    },
    /// Do not connect to this address.
    Refuse {
        /// A stable refusal code, for example hallpass's `not-listed`.
        code: String,
        /// One line for the operator.
        message: String,
    },
}

impl Admission {
    /// True for [`Admission::Allow`].
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }
}

/// Decides whether the connector may connect to a candidate address.
pub trait Admit: Send + Sync {
    /// The answer for `candidate`. Called once per candidate per connection
    /// attempt, including when a pooled connection would be reused.
    fn admit(&self, candidate: &Candidate<'_>) -> Admission;
}

impl<F> Admit for F
where
    F: Fn(&Candidate<'_>) -> Admission + Send + Sync,
{
    fn admit(&self, candidate: &Candidate<'_>) -> Admission {
        self(candidate)
    }
}
