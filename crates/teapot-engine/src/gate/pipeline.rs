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
//! 3. Then what [`UnboundGate`] decides about scope, which a pass does not
//!    replace (plan 9.5, "Scope and pass together": attack traffic needs
//!    both): with no pass, relayed traffic is allowed and tagged `unbound`
//!    and originated traffic needs scope; with a pass, relayed traffic is
//!    allowed (whether it went off-pass is known only at the address check:
//!    an `Admission::Allow` with no destination) and originated traffic
//!    still needs scope (empty in M1, so refused with `scope-required`).
//!
//! Owner: bn-3e1.

use teapot_core::names::canonical::{WireHost, canonicalize_server_name};
use teapot_core::names::extract::extract_names;

use super::decide::{Gate, Permit};
use super::refusal::{Refusal, RefusalCode};
use crate::pipeline::gate::{
    GateQuery, GateVerdict, Refusal as PipelineRefusal, RequestGate, UnboundGate,
};

/// The code for a wire name that is not the destination's.
pub const DESTINATION_DISAGREES: &str = "destination-disagrees";

impl Gate {
    /// The request-level check for a pipeline query: the [`Permit`] to hand
    /// to `Connector::connect_for`.
    ///
    /// # Errors
    ///
    /// The refusal, counted.
    pub fn permit_for(&self, query: &GateQuery<'_>) -> Result<Permit, Refusal> {
        let extraction = extract_names(query.request, query.facts);
        self.check_request(&extraction, query.provenance.policy())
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
            return UnboundGate.check(query);
        }
        if let Err(refusal) = self.destination_rule(query, &permit) {
            return GateVerdict::Refuse(to_pipeline(&refusal));
        }
        if query.provenance.is_relayed() {
            GateVerdict::allow()
        } else {
            // Scope still applies to originated traffic (M2 fills it in).
            UnboundGate.check(query)
        }
    }
}
