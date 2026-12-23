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
        self.permit_for_wire(query, None)
    }

    /// Admit the request together with the exact authority to be encoded.
    ///
    /// # Errors
    ///
    /// The refusal, counted.
    pub fn permit_h2(&self, query: &GateQuery<'_>, authority: &[u8]) -> Result<Permit, Refusal> {
        self.permit_for_wire(query, Some(authority))
    }

    fn permit_for_wire(
        &self,
        query: &GateQuery<'_>,
        authority: Option<&[u8]>,
    ) -> Result<Permit, Refusal> {
        let facts = judged_facts(query.facts, destination_moved(query));
        let query = GateQuery {
            facts: &facts,
            ..*query
        };
        let mut extraction = extract_names(query.request, query.facts);
        if let Some(authority) = authority {
            extraction.include_h2_authority(authority);
        }
        let mut permit = self.check_request(&extraction, query.provenance.policy())?;
        permit.bind_scope(self.scope_check(&query, &extraction)?);
        if let Some(authority) = authority {
            permit.bind_h2_authority(authority);
        }
        Ok(permit)
    }

    /// Every check [`RequestGate::check`] makes, as a [`Permit`]:
    /// [`Gate::permit_for`] and, when the gate is bound to a pass, the
    /// destination rule (module docs, step 2). The one function both the
    /// pipeline's gate and a job listener's dial-time decision call
    /// (bn-241n), so the two cannot drift apart.
    ///
    /// # Errors
    ///
    /// The refusal, counted.
    pub fn permit_checked(&self, query: &GateQuery<'_>) -> Result<Permit, Refusal> {
        self.permit_checked_for_wire(query, None)
    }

    pub(crate) fn permit_checked_for_wire(
        &self,
        query: &GateQuery<'_>,
        authority: Option<&[u8]>,
    ) -> Result<Permit, Refusal> {
        let permit = self.permit_for_wire(query, authority)?;
        if self.is_bound() {
            self.destination_rule(query, &permit)?;
        }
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
        if let Err(refusal) = self.permit_checked(query) {
            return GateVerdict::Refuse(to_pipeline(&refusal));
        }
        if !self.is_bound() {
            // Scope, for originated traffic, was checked in `permit_for`.
            return GateVerdict::Allow {
                tags: vec![UNBOUND_TAG.to_owned()],
            };
        }
        GateVerdict::allow()
    }
}

/// Gate for the HTTP relay. For an operator's HTTP Host edit, the connector
/// checks the complete permit against each candidate address, including on
/// pooled connections. All other requests, including TLS,
/// retain `Gate`'s stricter destination rule.
pub(crate) struct RelayGate(pub std::sync::Arc<Gate>);

impl RequestGate for RelayGate {
    fn check(&self, query: &GateQuery<'_>) -> GateVerdict {
        self.0.check(query)
    }

    fn check_intercept_edit(&self, query: &GateQuery<'_>) -> GateVerdict {
        if query.destination.scheme != teapot_core::flow::Scheme::Http {
            return self.0.check(query);
        }
        if let Err(refusal) = self.0.permit_for(query) {
            return GateVerdict::Refuse(to_pipeline(&refusal));
        }
        if self.0.is_bound() {
            GateVerdict::allow()
        } else {
            GateVerdict::Allow {
                tags: vec![UNBOUND_TAG.to_owned()],
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use teapot_core::flow::connection::{Destination, Scheme};
    use teapot_core::flow::{TlsFacts, WireBytes};

    use super::*;
    use crate::pipeline::provenance::{FlowProvenance, ListenerRole};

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

    // ---- `check` and `permit_checked` agree (bn-241n) ----------------------------

    #[derive(Debug)]
    struct FixedClock;

    impl crate::clock::Clock for FixedClock {
        fn now_utc(&self) -> time::OffsetDateTime {
            time::macros::datetime!(2030-01-01 00:10 UTC)
        }

        fn monotonic(&self) -> std::time::Duration {
            std::time::Duration::ZERO
        }
    }

    const PASS: &str = r#"format = 1
id = "pipeline-unit"
name = "pipeline unit"

[approval]
owner = "Owner"
reference = "unit"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-01T01:00:00Z"
revoked = false

[[destination]]
label = "app"
address = "192.0.2.10"
protocol = "tcp"
ports = [80]
names = ["app.test", "api.test"]

[[destination]]
label = "other"
address = "192.0.2.11"
protocol = "tcp"
ports = [80]
names = ["other.test"]
"#;

    fn request(target: &str, hosts: &[&str]) -> teapot_core::flow::Request {
        use teapot_core::flow::{Headers, HttpVersion, Request, RequestLine, Timing};
        let mut headers = Headers::default();
        let mut raw = format!("GET {target} HTTP/1.1\r\n");
        for host in hosts {
            headers.push("Host", *host);
            raw.push_str("Host: ");
            raw.push_str(host);
            raw.push_str("\r\n");
        }
        raw.push_str("\r\n");
        Request {
            line: Some(RequestLine {
                method: WireBytes::from("GET"),
                target: WireBytes::from(target),
                version: HttpVersion::from_bytes(b"HTTP/1.1"),
            }),
            headers,
            body: None,
            trailers: None,
            raw_head: WireBytes::from(raw.as_str()),
            anomalies: Vec::new(),
            timing: Timing::starting(time::macros::datetime!(2030-01-01 00:10 UTC)),
        }
    }

    /// One query: the request line's target, the `Host` headers, the
    /// destination host, whether it entered relayed, whether a stage moved
    /// it, whether it came through [`tunnel`]'s tunnel, and the code a
    /// bound gate gives (`allow` when none).
    struct Case {
        target: &'static str,
        hosts: &'static [&'static str],
        destination: &'static str,
        relayed: bool,
        moved: bool,
        tunnel: bool,
        bound: &'static str,
    }

    const fn case(
        target: &'static str,
        hosts: &'static [&'static str],
        destination: &'static str,
        relayed: bool,
        moved: bool,
        tunnel: bool,
        bound: &'static str,
    ) -> Case {
        Case {
            target,
            hosts,
            destination,
            relayed,
            moved,
            tunnel,
            bound,
        }
    }

    const CASES: &[Case] = &[
        case("/", &["app.test"], "app.test", true, false, false, "allow"),
        case("/", &["app.test"], "app.test", false, false, false, "allow"),
        case(
            "/",
            &["api.test"],
            "app.test",
            true,
            false,
            false,
            DESTINATION_DISAGREES,
        ),
        case(
            "/",
            &["api.test"],
            "app.test",
            false,
            false,
            false,
            DESTINATION_DISAGREES,
        ),
        case(
            "/",
            &["app.test"],
            "other.test",
            false,
            true,
            false,
            DESTINATION_DISAGREES,
        ),
        case(
            "/",
            &["app.test"],
            "other.test",
            false,
            true,
            true,
            DESTINATION_DISAGREES,
        ),
        case(
            "/",
            &["app.test"],
            "192.0.2.10",
            false,
            true,
            false,
            DESTINATION_DISAGREES,
        ),
        // Originated: scope reads the destination first.
        case(
            "/",
            &["app.test"],
            "bad host!",
            false,
            true,
            false,
            "out-of-scope",
        ),
        case(
            "/",
            &["app.test"],
            "bad host!",
            true,
            false,
            false,
            "name-unreadable",
        ),
        case(
            "/",
            &["app.test", "api.test"],
            "app.test",
            true,
            false,
            false,
            "host-headers-disagree",
        ),
        case(
            "http://other.test/",
            &["app.test"],
            "other.test",
            false,
            false,
            false,
            "host-disagrees",
        ),
        case(
            "/",
            &["third.test"],
            "third.test",
            false,
            false,
            false,
            "out-of-scope",
        ),
        // The tunnel names `app.example.test`; unmoved, its names count.
        case(
            "/",
            &["app.test"],
            "app.test",
            false,
            false,
            true,
            "host-disagrees",
        ),
    ];

    fn query_parts(
        c: &Case,
    ) -> (
        teapot_core::flow::Request,
        Destination,
        FlowProvenance,
        ConnectionFacts,
    ) {
        let mut provenance = FlowProvenance::from_listener(if c.relayed {
            ListenerRole::Main
        } else {
            ListenerRole::Job(teapot_core::flow::Origin::Crawl)
        });
        if c.moved {
            let _ = provenance.note_edit(EditScope::Destination);
        }
        let facts = if c.tunnel {
            tunnel()
        } else {
            ConnectionFacts::default()
        };
        let destination = Destination {
            scheme: Scheme::Http,
            host: c.destination.to_owned(),
            port: 80,
        };
        (request(c.target, c.hosts), destination, provenance, facts)
    }

    fn agree(gate: &Gate, bound: bool) {
        for (i, c) in CASES.iter().enumerate() {
            let (request, destination, provenance, facts) = query_parts(c);
            let query = GateQuery {
                request: &request,
                destination: &destination,
                provenance: &provenance,
                facts: &facts,
            };
            let checked = gate
                .permit_checked(&query)
                .err()
                .map(|r| to_pipeline(&r).code);
            let verdict = match gate.check(&query) {
                GateVerdict::Refuse(r) => Some(r.code),
                GateVerdict::Allow { .. } => None,
            };
            assert_eq!(verdict, checked, "case {i} (bound {bound})");
            if bound {
                assert_eq!(
                    verdict.as_deref().unwrap_or("allow"),
                    c.bound,
                    "case {i}: the table's code"
                );
            }
        }
    }

    fn check_intercept_host_gate(bound: &Gate) {
        // Only an explicit intercept edit on cleartext HTTP uses the relaxed
        // rule. The final request still passes scope and name-conflict checks.
        let relay = RelayGate(std::sync::Arc::new(bound.clone()));
        let (req, mut destination, provenance, facts) = query_parts(&case(
            "/",
            &["api.test"],
            "app.test",
            false,
            false,
            false,
            "",
        ));
        let query = GateQuery {
            request: &req,
            destination: &destination,
            provenance: &provenance,
            facts: &facts,
        };
        assert!(matches!(relay.check(&query), GateVerdict::Refuse(_)));
        assert!(matches!(
            relay.check_intercept_edit(&query),
            GateVerdict::Allow { .. }
        ));
        destination.scheme = Scheme::Https;
        let query = GateQuery {
            request: &req,
            destination: &destination,
            provenance: &provenance,
            facts: &facts,
        };
        assert!(matches!(
            relay.check_intercept_edit(&query),
            GateVerdict::Refuse(_)
        ));
        let (req, destination, provenance, facts) = query_parts(&case(
            "/",
            &["third.test"],
            "app.test",
            false,
            false,
            false,
            "",
        ));
        let query = GateQuery {
            request: &req,
            destination: &destination,
            provenance: &provenance,
            facts: &facts,
        };
        assert!(matches!(
            relay.check_intercept_edit(&query),
            GateVerdict::Refuse(_)
        ));
        let (req, destination, provenance, facts) = query_parts(&case(
            "/",
            &["app.test", "api.test"],
            "app.test",
            false,
            false,
            false,
            "",
        ));
        let query = GateQuery {
            request: &req,
            destination: &destination,
            provenance: &provenance,
            facts: &facts,
        };
        assert!(matches!(
            relay.check_intercept_edit(&query),
            GateVerdict::Refuse(_)
        ));
    }

    #[test]
    fn check_refuses_exactly_when_permit_checked_errs_with_the_same_code() {
        use std::os::unix::fs::PermissionsExt as _;

        use teapot_core::scope::{Scope, ScopeEntry};

        use crate::gate::GateSettings;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("p.pass.toml");
        std::fs::write(&path, PASS).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let clock: crate::clock::SharedClock = std::sync::Arc::new(FixedClock);
        let mut scope = Scope::default();
        for host in [
            "app.test",
            "api.test",
            "other.test",
            "192.0.2.10",
            "bad host!",
        ] {
            if let Ok(entry) = ScopeEntry::parse(host) {
                let _ = scope.add(entry);
            }
        }
        let bound = Gate::bound(
            hallpass::load(&path).expect("load"),
            GateSettings::default(),
            clock.clone(),
        );
        bound.scope().replace(scope.clone());
        agree(&bound, true);
        check_intercept_host_gate(&bound);
        let unbound = Gate::unbound(GateSettings::default(), clock);
        unbound.scope().replace(scope);
        agree(&unbound, false);
    }
}
