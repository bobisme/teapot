//! The gate as the flow pipeline's [`RequestGate`] (bn-3ad,
//! `pipeline/gate.rs`): the request-level check point on the final request.
//!
//! [`RequestGate::check`] for [`Gate`]:
//!
//! 1. The wire names of the final request (`extract_names` over the request
//!    and the client connection's facts) and the pass state, by
//!    [`Gate::check_request`] with `FlowProvenance::policy()`. Unreadable or
//!    conflicting names are refused with no pass too (lead decision:
//!    conflicting `Host` headers are never forwarded).
//! 2. With a pass, every wire name must be the destination's own name (an
//!    IP-literal destination carries none), code `destination-disagrees`.
//!    The pipeline connects with the destination only, so the connector's
//!    address check asks about the destination's name; this rule makes sure
//!    no other name rides on that answer. A caller that hands the
//!    [`Permit`] to `Connector::connect_for` ([`Gate::permit_for`]) gets
//!    every name asked about at each address instead, and does not need the
//!    rule; it is the seam for the proxy loop (bn-2g9).
//! 3. Scope, which a pass does not replace (plan 9.5, "Scope and pass
//!    together": attack traffic needs both). Originated traffic must be
//!    canonically spelled and in scope (`super::scope`, bn-1xl), with or
//!    without a pass; this is part of [`Gate::permit_for`], so the HTTP/1
//!    loop's second call, just before it connects and writes, checks it
//!    again on the scope then in force. Relayed traffic is not scope-bound.
//!    With no pass, what is allowed is tagged `unbound`; with a pass,
//!    relayed traffic is allowed here (whether it went off-pass is known
//!    only at the address check: an `Admission::Allow` with no destination).
//!
//! Owner: bn-3e1; the scope step is bn-1xl's.

use teapot_core::names::canonical::{WireHost, canonicalize_server_name};
use teapot_core::names::extract::extract_names;

use super::decide::{Gate, Permit};
use super::refusal::{Refusal, RefusalCode};
use crate::pipeline::gate::{
    GateQuery, GateVerdict, Refusal as PipelineRefusal, RequestGate, UNBOUND_TAG,
};

/// The code for a wire name that is not the destination's.
pub const DESTINATION_DISAGREES: &str = "destination-disagrees";

impl Gate {
    /// The request-level check for a pipeline query: the [`Permit`] to hand
    /// to `Connector::connect_for`. For originated traffic this includes the
    /// scope check (`super::scope`).
    ///
    /// # Errors
    ///
    /// The refusal, counted.
    pub fn permit_for(&self, query: &GateQuery<'_>) -> Result<Permit, Refusal> {
        let extraction = extract_names(query.request, query.facts);
        let permit = self.check_request(&extraction, query.provenance.policy())?;
        self.scope_check(query)?;
        Ok(permit)
    }

    fn destination_rule(&self, query: &GateQuery<'_>, permit: &Permit) -> Result<(), Refusal> {
        let host = &query.destination.host;
        let disagrees = match canonicalize_server_name(host.as_bytes()) {
            Ok(WireHost::Name(name)) => {
                permit.has_address() || permit.names().iter().any(|n| *n != name)
            }
            Ok(WireHost::Address(_)) => !permit.names().is_empty(),
            Ok(_) | Err(_) => {
                return Err(self.refuse(Refusal::new(
                    RefusalCode::NameUnreadable,
                    "the destination host cannot be read, so it cannot be checked against the pass",
                )));
            }
        };
        if disagrees {
            return Err(self.refuse(Refusal::new(
                RefusalCode::NamesConflict(DESTINATION_DISAGREES),
                "the request carries a host name other than its destination's; a server may read either, so the request is not sent",
            )));
        }
        Ok(())
    }
}

fn to_pipeline(refusal: &Refusal) -> PipelineRefusal {
    PipelineRefusal::new(refusal.code(), refusal.line())
}

impl RequestGate for Gate {
    fn check(&self, query: &GateQuery<'_>) -> GateVerdict {
        let permit = match self.permit_for(query) {
            Ok(permit) => permit,
            Err(refusal) => return GateVerdict::Refuse(to_pipeline(&refusal)),
        };
        if !self.is_bound() {
            // Scope, for originated traffic, was checked in `permit_for`.
            return GateVerdict::Allow {
                tags: vec![UNBOUND_TAG.to_owned()],
            };
        }
        if let Err(refusal) = self.destination_rule(query, &permit) {
            return GateVerdict::Refuse(to_pipeline(&refusal));
        }
        GateVerdict::allow()
    }
}
