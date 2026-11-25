//! The request gate the pipeline calls: the pass and scope decision on the
//! final request, immediately before it is sent (plan 6.5, 9.5).
//!
//! The pipeline asks [`RequestGate::check`] exactly once per flow, after every
//! request stage has run (or, for a streamed request, after the headers
//! phase), and before it asks for an upstream connection. A refusal becomes a
//! local reply and a captured flow in state `error`; the upstream is never
//! dialled. The per-address check that hallpass makes at connect time
//! (`upstream::gate_hook`, bn-3e1) is a second, separate gate in the
//! connector; its refusal reaches the pipeline as
//! `Input::ConnectFailed` with a [`Refusal`].
//!
//! # With no pass attached
//!
//! [`UnboundGate`] is the production default, before bn-3e1 attaches a pass
//! (`// bn-3e1` seam: the engine context gains the pass gate, which wraps
//! this one). It follows plan 1.5 point 3 and 9.5: with no pass, teapot is
//! "unbound" and says so, relayed traffic is allowed and tagged `unbound`,
//! and scope is still required for anything teapot originates (an edited
//! relay included). [`UnboundGate`] has no scope of its own, so it is the
//! empty scope, and the empty-scope refusal stays (decided 2026-11-19):
//! every originated request is refused with `out-of-scope` and the exact
//! `teapot scope add <host>` named (bn-1xl, `gate::scope`). The engine's
//! gate (`gate::Gate`) carries the scope in force instead.
//!
//! An allow-everything gate exists only for this module's own tests.
//!
//! Owner: bn-3ad (the trait and the default); bn-3e1 implements the pass
//! gate, bn-3p1 the policy lock above it.

use teapot_core::flow::{ConnectionFacts, Destination, Request};

use super::provenance::FlowProvenance;

/// Tag on a relayed flow allowed with no pass attached.
pub const UNBOUND_TAG: &str = "unbound";

/// Tag on a relayed flow sent off-pass (plan 9.5, D1).
///
/// Under `pass.relay = "allow"`, an address no destination of the pass
/// lists. Known only once the connector's address check admitted it, so the
/// driver adds it on `Input::Connected` (`Upstream::off_pass`), not the
/// request gate.
pub const OFF_PASS_TAG: &str = "off-pass";

/// What the gate sees: the final request and everything about where it goes.
#[derive(Debug, Clone, Copy)]
pub struct GateQuery<'a> {
    /// The request as it will be sent (after every stage), before the
    /// next-hop rewrite.
    pub request: &'a Request,
    /// Where it goes.
    pub destination: &'a Destination,
    /// Its provenance: the policy provenance decides relayed or originated.
    pub provenance: &'a FlowProvenance,
    /// The client connection's facts (listener, `CONNECT` authority, client
    /// TLS server name): the wire names the gate checks come from these and
    /// the request (`teapot_core::names::extract_names`).
    pub facts: &'a ConnectionFacts,
}

/// The gate's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateVerdict {
    /// Send it. The tags go on the flow (`off-pass`, `unbound`).
    Allow {
        /// Tags to add to the flow.
        tags: Vec<String>,
    },
    /// Do not send it.
    Refuse(Refusal),
}

impl GateVerdict {
    /// Allowed with no tags.
    #[must_use]
    pub const fn allow() -> Self {
        Self::Allow { tags: Vec::new() }
    }
}

/// Why a request was refused: a stable code and a message for people.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("refused ({code}): {message}")]
pub struct Refusal {
    /// Stable code (hallpass's refusal codes, `out-of-scope`, ...).
    pub code: String,
    /// What happened and how to fix it, in one or two sentences.
    pub message: String,
    /// Tags the refused flow gets (bn-2bfz: `browser-own`); usually none.
    pub tags: Vec<String>,
}

impl Refusal {
    /// A refusal.
    #[must_use]
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
            tags: Vec::new(),
        }
    }

    /// The refusal with `tag` on its flow.
    #[must_use]
    pub fn with_tag(mut self, tag: &str) -> Self {
        self.tags.push(tag.to_owned());
        self
    }
}

/// The pass and scope decision on a request about to be sent.
pub trait RequestGate: Send + Sync {
    /// Decides. Called once per flow, never after anything was written
    /// upstream. Must not block.
    fn check(&self, query: &GateQuery<'_>) -> GateVerdict;

    /// Decide an intercepted request whose Host was changed by the operator
    /// and is still that value. Implementations may support a wire Host
    /// distinct from the connection destination while still checking every
    /// wire name and the selected address.
    fn check_intercept_edit(&self, query: &GateQuery<'_>) -> GateVerdict {
        self.check(query)
    }
}

/// The default with no pass attached (module docs): relayed traffic allowed
/// and tagged `unbound`; originated traffic refused for want of scope.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnboundGate;

impl RequestGate for UnboundGate {
    fn check(&self, query: &GateQuery<'_>) -> GateVerdict {
        if query.provenance.is_relayed() {
            GateVerdict::Allow {
                tags: vec![UNBOUND_TAG.to_owned()],
            }
        } else {
            // bn-1xl: the empty scope refuses, naming the fix.
            match crate::gate::scope::check_originated(
                &teapot_core::scope::Scope::default(),
                query.request,
                query.facts,
                query.destination,
            ) {
                Ok(()) => GateVerdict::allow(),
                Err(refusal) => GateVerdict::Refuse(Refusal::new(refusal.code(), refusal.line())),
            }
        }
    }
}

/// Allows everything. Tests only.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowAll;

#[cfg(test)]
impl RequestGate for AllowAll {
    fn check(&self, _: &GateQuery<'_>) -> GateVerdict {
        GateVerdict::allow()
    }
}
