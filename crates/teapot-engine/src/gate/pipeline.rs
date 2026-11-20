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
//! # A request a stage moved (bn-etr1, lead decision 2026-11-20)
//!
//! The `CONNECT` authority and the client's TLS server name are facts of the
//! client-side connection: they name what the client asked for, not what
//! teapot sends. For a request a stage sent somewhere else (a recorded
//! `EditScope::Destination`: `map-remote`, a `Host`-changing header rule, an
//! intercept edit of the host), the gate judges the request as it will be
//! sent: its request line and `Host` names, and the new destination, which is
//! also the name the connector sends upstream as the TLS server name and
//! verifies the certificate against (`upstream::connector`, `Target`). The
//! two client-side names are left out of every check ([`judged_facts`]); they
//! never reach the wire, since teapot ends the client's tunnel and TLS and
//! opens its own connection to the new destination. For every other request
//! (unedited, or edited in content only) nothing changes: the tunnel's names
//! are names of the request and must agree with the rest.
//!
//! Owner: bn-3e1; the scope step is bn-1xl's.

use std::borrow::Cow;

use teapot_core::flow::ConnectionFacts;
use teapot_core::names::canonical::{WireHost, canonicalize_server_name};
use teapot_core::names::extract::extract_names;

use super::decide::{Gate, Permit};
use super::refusal::{Refusal, RefusalCode};
use crate::pipeline::gate::{
    GateQuery, GateVerdict, Refusal as PipelineRefusal, RequestGate, UNBOUND_TAG,
};
use crate::pipeline::provenance::EditScope;

/// The code for a wire name that is not the destination's.
pub const DESTINATION_DISAGREES: &str = "destination-disagrees";

/// The client connection's facts a request is judged with.
///
/// `facts` unchanged, unless `destination_moved`, in which case without the
/// `CONNECT` authority and the client's TLS server name (module docs, "A
/// request a stage moved"). `destination_moved` must be true only when a stage changed where
/// the request goes (`EditScope::Destination`, the new destination differing
/// from the one the request arrived with); the gate's own callers read it
/// from the provenance ([`destination_moved`]).
#[must_use]
pub fn judged_facts(facts: &ConnectionFacts, destination_moved: bool) -> Cow<'_, ConnectionFacts> {
    if !destination_moved || (facts.connect_authority.is_none() && facts.client_tls.is_none()) {
        return Cow::Borrowed(facts);
    }
    Cow::Owned(ConnectionFacts {
        connect_authority: None,
        client_tls: None,
        ..facts.clone()
    })
}

/// True when the query's provenance records that a stage moved the request's
/// destination.
#[must_use]
pub fn destination_moved(query: &GateQuery<'_>) -> bool {
    query.provenance.edit() == EditScope::Destination
}

impl Gate {
    /// The request-level check for a pipeline query: the [`Permit`] to hand
    /// to `Connector::connect_for`. For originated traffic this includes the
    /// scope check (`super::scope`). A request a stage moved is judged as it
    /// will be sent ([`judged_facts`]).
    ///
    /// # Errors
    ///
    /// The refusal, counted.
    pub fn permit_for(&self, query: &GateQuery<'_>) -> Result<Permit, Refusal> {
        let facts = judged_facts(query.facts, destination_moved(query));
        let query = GateQuery {
            facts: &facts,
            ..*query
        };
        let extraction = extract_names(query.request, query.facts);
        let permit = self.check_request(&extraction, query.provenance.policy())?;
        self.scope_check(&query)?;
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

#[cfg(test)]
mod tests {
    use teapot_core::flow::{TlsFacts, WireBytes};

    use super::*;

    fn tunnel() -> ConnectionFacts {
        ConnectionFacts {
            connect_authority: Some(WireBytes::from("app.example.test:443")),
            client_tls: Some(TlsFacts {
                version: "TLSv1_3".to_owned(),
                cipher: "TLS13_AES_128_GCM_SHA256".to_owned(),
                sni: Some("app.example.test".to_owned()),
                alpn: None,
            }),
            ..ConnectionFacts::default()
        }
    }

    #[test]
    fn only_a_moved_request_loses_the_client_side_names() {
        let facts = tunnel();
        assert!(matches!(judged_facts(&facts, false), Cow::Borrowed(f) if *f == facts));
        let moved = judged_facts(&facts, true);
        assert_eq!(moved.connect_authority, None);
        assert_eq!(moved.client_tls, None);
        assert_eq!(
            ConnectionFacts {
                connect_authority: facts.connect_authority.clone(),
                client_tls: facts.client_tls.clone(),
                ..moved.into_owned()
            },
            facts,
            "nothing else changes"
        );
        let plain = ConnectionFacts::default();
        assert!(matches!(judged_facts(&plain, true), Cow::Borrowed(_)));
    }
}
