//! Reverse mode.
//!
//! Plan 3.1, 6.2, 6.3, 9.5: with `--mode reverse:<scheme>://host[:port]`,
//! every request on the main listener goes to that one target, through the
//! normal pipeline and gate, provenance relayed (the operator chose the
//! target by starting the mode). A reverse listener is not a forward proxy:
//! nothing a client sends can make it reach anything but the target.
//!
//! # A request ([`ReverseRoute::route`])
//!
//! - **The target.** The scheme, host and port are the mode's; a port the
//!   URL leaves out is the scheme's (80 or 443). The request's own `Host`,
//!   its TLS server name and anything else it names never choose where it
//!   goes.
//! - **Origin-form only.** The request target is kept as sent (`/path?q`,
//!   or `*` for `OPTIONS`). An absolute-form target (`http://h/x`), an
//!   authority-form one and `CONNECT` are refused `400` with the reason,
//!   recorded as an `error` flow, and nothing is dialled: a client that
//!   talks to this listener as to a forward proxy is told so, and `CONNECT`
//!   is what would make it an open proxy.
//! - **`Host`.** By default the request is sent with one `Host`, the
//!   target's authority (`target` or `target:port`, the port only when it is
//!   not the scheme's): the client's `Host` is replaced, every copy of it,
//!   and a request with none (an HTTP/1.0 client) gets the target's. The
//!   client's `Host` is kept in the flow as data: the request *as received*
//!   is recorded exactly as the client sent it, the request *as sent* has
//!   the target's `Host`. Sending a client-chosen `Host` to the target is a
//!   classic source of surprises, so it is never done by default.
//! - **`--keep-host`** keeps the client's `Host` for virtual-host testing
//!   (a request with none still gets the target's). The connection still
//!   goes to the target's address; the kept name is checked against the
//!   pass at that address like every wire name (`Gate::permit_for` and
//!   `Connector::connect_for`): on a pass destination that lists names it
//!   must be listed (`name-not-listed` otherwise). For the pipeline's
//!   request-level check the kept name stands for the destination
//!   ([`ReverseRoute::gate_destination`]): that check's rule "every wire
//!   name is the destination's" exists for callers that dial without the
//!   permit, and the proxy loop always dials with it.
//! - **The client side's names.** The client's TLS server name names this
//!   listener, as the client dialled it; teapot ends that TLS and opens its
//!   own connection to the target, so it never reaches the wire. The gate
//!   judges a reverse request without it ([`ReverseRoute::judged_facts`],
//!   the same rule as for a request a stage moved, `gate::pipeline`).
//!   Upstream, the TLS server name is always the target's.
//! - **`Location` and cookies are not rewritten.** A redirect to the
//!   target's real name takes the client off the reverse listener; that is
//!   what the target said, and rewriting it would change it silently.
//! - **The setup page is off** (`http://teapot.invalid/` is forwarded to the
//!   target like any other request): on a reverse listener it would shadow
//!   the target.
//!
//! Hostile clients meet the proxy loop's own codec, limits and timeouts
//! (`relay::http1`, `pipeline::driver`): reverse mode adds no parser. A
//! request whose `Host` is absent or unreadable still goes to the target
//! (by default its `Host` is replaced) and never panics.
//!
//! # The client's TLS ([`serve`])
//!
//! The listener peeks at the first bytes (`dispatch`): a TLS handshake
//! record is intercepted (`tls::intercept`) with a leaf for the server name
//! the client sent when it sent one, else for the target's host (a bare-IP
//! target gets an IP leaf). The bone says "a leaf for the target name"; a
//! client that dials the target's name (`curl --resolve target:443:...`)
//! sends that name and gets exactly that, and a client that dialled the
//! listener by another name (`localhost`) validates that name, so a leaf for
//! the target would fail it for nothing: the client sees a certificate for
//! what it asked for, and nothing it asked for chooses the destination. The
//! ALPN offer is the regular listener's (`http/1.1` only: HTTP/2 is not
//! terminated in M4). Anything else is served as plain HTTP/1. A failed
//! client handshake is counted (`tls.client_failures`), logged and closes
//! the connection; no flow is recorded, since no request was read.
//!
//! # At start ([`check_target`], [`refuse_own_listener`])
//!
//! Scope and the pass apply to the target exactly as to any destination.
//! Before the listener binds, the target is resolved and its addresses
//! checked against the pass as originated traffic would be (no off-pass
//! relay): a target the pass does not permit stops the start with the fix,
//! and nothing is dialled. Every connection is checked again, as usual
//! (a name can resolve differently later). Once the listener is bound, a
//! target that is the listener itself is refused (the loop guard,
//! `relay::loop_guard`, refuses it per connection as well).
//!
//! Owner: bn-arg6 (M4, notes/m4-layout.md).

use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};

use asupersync::Cx;
use teapot_core::flow::{ConnectionFacts, Destination, Request, Scheme};
use teapot_core::mode::Mode;
use teapot_core::names::canonical::{WireHost, canonicalize_authority};

use crate::ca::mint::LeafName;
use crate::dispatch::{ConnContext, Ended, Failure};
use crate::gate::Gate;
use crate::obs::counters::TlsSide;
use crate::pipeline::provenance::ListenerRole;
use crate::prefixed::Prefixed;
use crate::relay::http1::{ConnInfo, serve_http1};
use crate::relay::loop_guard::is_own_listener;
use crate::stream::ConnStream;
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// The first byte of a TLS handshake record.
const TLS_HANDSHAKE: u8 = 0x16;

/// Where a reverse listener sends every request, and how (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReverseRoute {
    /// The target: scheme, canonical host, port.
    target: Destination,
    /// The target's host as the gate and the leaf name read it.
    host: WireHost,
    /// The `Host` value sent: `host` or `host:port`.
    authority: String,
    /// `--keep-host`.
    keep_host: bool,
}

/// The mode's target cannot be used (the mode parser lets through only
/// what this accepts, so this is a guard, not a path).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the reverse target {target} cannot be used: {why}")]
pub struct BadTarget {
    /// The target as written.
    pub target: String,
    /// Why.
    pub why: &'static str,
}

impl ReverseRoute {
    /// The route of `mode` with `keep_host`; `None` for a mode that is not
    /// reverse.
    ///
    /// # Errors
    ///
    /// [`BadTarget`] for a target with no usable host or port.
    pub fn of_mode(mode: &Mode, keep_host: bool) -> Result<Option<Self>, BadTarget> {
        let Mode::Reverse { target } = mode else {
            return Ok(None);
        };
        let bad = |why| BadTarget {
            target: target.as_str().to_owned(),
            why,
        };
        let scheme = match target.scheme() {
            "http" => Scheme::Http,
            "https" => Scheme::Https,
            _ => return Err(bad("the scheme is not http or https")),
        };
        let host = target
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| bad("it has no host"))?;
        // `Url::port` is `None` for the scheme's own port: the `Host` value
        // then names no port, as a browser would send it.
        let authority = target
            .port()
            .map_or_else(|| host.to_owned(), |port| format!("{host}:{port}"));
        let destination = Destination::of_authority(authority.as_bytes(), scheme)
            .ok_or_else(|| bad("the host or port cannot be read"))?;
        let host = canonicalize_authority(authority.as_bytes())
            .map_err(|_| bad("the host cannot be read"))?;
        Ok(Some(Self {
            target: destination,
            host,
            authority,
            keep_host,
        }))
    }

    /// The target.
    #[must_use]
    pub const fn target(&self) -> &Destination {
        &self.target
    }

    /// The `Host` value sent by default: `host`, or `host:port` when the
    /// port is not the scheme's.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// `--keep-host`.
    #[must_use]
    pub const fn keeps_host(&self) -> bool {
        self.keep_host
    }

    /// The leaf name for a client that sends no server name: the target's
    /// host (an IP leaf for an address).
    #[must_use]
    pub fn leaf_name(&self) -> Option<LeafName> {
        LeafName::from_wire(self.host.clone()).ok()
    }

    /// The target's name, when it is one (an address has none).
    #[must_use]
    pub const fn name(&self) -> Option<&teapot_core::names::canonical::CanonicalName> {
        match &self.host {
            WireHost::Name(name) => Some(name),
            _ => None,
        }
    }

    /// The request as it is sent, and where (module docs, "A request").
    ///
    /// # Errors
    ///
    /// [`Refused`]: the request is answered `400` with its text.
    pub fn route(&self, request: &Request) -> Result<Routed, Refused> {
        let line = request.line.as_ref().ok_or(Refused::NoRequestLine)?;
        if line.method.as_bytes().eq_ignore_ascii_case(b"CONNECT") {
            return Err(Refused::Connect { target: self.url() });
        }
        let target = line.target.as_bytes();
        let origin_form = target.first() == Some(&b'/') || target == b"*";
        if !origin_form {
            return Err(if target.windows(3).any(|w| w == b"://") {
                Refused::AbsoluteForm { target: self.url() }
            } else {
                Refused::NotOriginForm { target: self.url() }
            });
        }
        let mut sent = request.clone();
        if !self.keep_host || !sent.headers.contains(b"host") {
            sent.headers
                .set(b"host", self.authority.as_bytes().to_vec());
        }
        Ok(Routed {
            request: sent,
            destination: self.target.clone(),
        })
    }

    /// The destination the pipeline's request-level check is asked about
    /// for `request` going to `destination`: `destination`, except that
    /// with `--keep-host` a request still going to the target is asked
    /// about as the kept `Host`'s name at the target's scheme and port
    /// (module docs). A request a stage moved elsewhere is asked about
    /// where it goes now.
    #[must_use]
    pub fn gate_destination(&self, request: &Request, destination: &Destination) -> Destination {
        if !self.keep_host || *destination != self.target {
            return destination.clone();
        }
        match request
            .headers
            .get(b"host")
            .map(|h| canonicalize_authority(h.trim_ascii()))
        {
            Some(Ok(WireHost::Name(name))) => Destination {
                host: name.as_str().to_owned(),
                ..self.target.clone()
            },
            _ => self.target.clone(),
        }
    }

    /// The connection facts a reverse request is judged with: without the
    /// client side's names (module docs).
    #[must_use]
    pub fn judged_facts(facts: &ConnectionFacts) -> Cow<'_, ConnectionFacts> {
        crate::gate::pipeline::judged_facts(facts, true)
    }

    /// The target as a URL, for messages.
    #[must_use]
    pub fn url(&self) -> String {
        format!("{}://{}", self.target.scheme.as_str(), self.authority)
    }
}

/// A routed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Routed {
    /// The request as it goes on (the `Host` set, module docs).
    pub request: Request,
    /// The target.
    pub destination: Destination,
}

/// Why a reverse listener refused a request: answered `400` with this text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// `CONNECT`.
    #[error(
        "CONNECT is refused: this is a reverse listener that sends every request to {target}, \
         not a forward proxy; send the request itself (GET /path)"
    )]
    Connect {
        /// The target.
        target: String,
    },
    /// An absolute-form target.
    #[error(
        "an absolute-form request target is refused: this is a reverse listener that sends every \
         request to {target}, not a forward proxy; send origin-form (GET /path) to it directly"
    )]
    AbsoluteForm {
        /// The target.
        target: String,
    },
    /// Anything else that is not origin-form or `*`.
    #[error(
        "the request target is not origin-form: this reverse listener sends every request to \
         {target}; send origin-form (GET /path)"
    )]
    NotOriginForm {
        /// The target.
        target: String,
    },
    /// No request line.
    #[error("the request line did not parse")]
    NoRequestLine,
}

// ---- the connection -----------------------------------------------------------

/// Serves one connection of a reverse listener: `first` holds the bytes the
/// dispatcher read (module docs, "The client's TLS").
pub async fn serve<S, R, D>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    route: &ReverseRoute,
    stream: S,
    facts: ConnectionFacts,
    first: Vec<u8>,
) -> Ended
where
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
{
    if first.first() != Some(&TLS_HANDSHAKE) {
        let info = ConnInfo {
            facts,
            role: ListenerRole::Main,
            first,
            inside_tunnel: false,
        };
        return serve_http1(cx, ctx, stream, info).await;
    }
    let Some(minter) = ctx.minter.get() else {
        // The engine always has a CA; only a lab test without one gets here.
        tracing::warn!(connection = ?facts.id, "TLS to a reverse listener with no CA; closed");
        return Ended::Failed(Failure::Unusable("tls-without-ca"));
    };
    let stream = Prefixed::new(first, stream);
    let accepted = ctx
        .interception
        .accept(cx, stream, &minter, route.leaf_name())
        .await;
    match accepted {
        Ok(done) => {
            ctx.counters.tls_handshake(TlsSide::Client, true);
            let info = ConnInfo {
                facts: ConnectionFacts {
                    client_tls: Some(done.facts.clone()),
                    ..facts
                },
                role: ListenerRole::Main,
                first: Vec::new(),
                inside_tunnel: false,
            };
            if let Some(limits) = ctx.interception.http2()
                && done.stream.alpn_protocol() == Some(crate::tls::intercept::HTTP_2)
            {
                return Box::pin(crate::relay::h2::serve(
                    cx,
                    ctx,
                    done.stream,
                    info.facts,
                    info.role,
                    Vec::new(),
                    limits,
                ))
                .await;
            }
            // Boxed: the TLS loop is a large future.
            Box::pin(serve_http1(cx, ctx, done.stream, info)).await
        }
        Err(failure) => {
            ctx.counters.tls_handshake(TlsSide::Client, false);
            tracing::info!(connection = ?facts.id, kind = %failure.kind, "client TLS handshake to the reverse listener failed");
            if cx.is_cancel_requested() {
                Ended::Cancelled
            } else {
                Ended::Failed(Failure::Unusable("client-tls-failed"))
            }
        }
    }
}

// ---- at start -------------------------------------------------------------------

/// The reverse target cannot be served: the start stops.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StartRefused {
    /// The pass does not permit any address of the target.
    #[error("the reverse target {target} is not permitted: {refusal}")]
    NotPermitted {
        /// The target URL.
        target: String,
        /// The gate's refusal line (address, rule, message, fix).
        refusal: String,
    },
    /// The target's name does not resolve.
    #[error("the reverse target {target} does not resolve: {why}")]
    Unresolved {
        /// The target URL.
        target: String,
        /// The resolver's reason.
        why: String,
    },
    /// The target is teapot's own listener.
    #[error("the reverse target {target} is teapot's own listener {listener}: it would loop")]
    OwnListener {
        /// The target URL.
        target: String,
        /// The listener.
        listener: SocketAddr,
    },
    /// The target cannot be used at all.
    #[error(transparent)]
    BadTarget(#[from] BadTarget),
}

impl StartRefused {
    /// The stable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NotPermitted { .. } => "reverse-target-not-permitted",
            Self::Unresolved { .. } => "reverse-target-unresolved",
            Self::OwnListener { .. } => "loop-detected",
            Self::BadTarget(_) => "reverse-target-bad",
        }
    }

    /// What to do.
    #[must_use]
    pub const fn fix(&self) -> &'static str {
        match self {
            Self::NotPermitted { .. } => {
                "choose a target the attached pass lists (teapot pass show), or attach a pass that lists it"
            }
            Self::Unresolved { .. } => "check the name, or pin it: teapot hosts add NAME=ADDR",
            Self::OwnListener { .. } => {
                "choose the real target, or listen elsewhere: teapot proxy start --listen 127.0.0.1:0"
            }
            Self::BadTarget(_) => "teapot proxy start --mode reverse:https://app.example.test",
        }
    }
}

/// The target's candidate addresses: the literal, or what its name
/// resolves to.
async fn addresses<R: Resolve>(
    cx: &Cx,
    route: &ReverseRoute,
    resolver: &R,
) -> Result<Vec<SocketAddr>, StartRefused> {
    let port = route.target.port;
    let ips: Vec<IpAddr> = match &route.host {
        WireHost::Address(ip) => vec![*ip],
        WireHost::Name(name) => {
            resolver
                .resolve(cx, name.as_str())
                .await
                .map_err(|e| StartRefused::Unresolved {
                    target: route.url(),
                    why: e.to_string(),
                })?
                .addrs
        }
        _ => {
            return Err(BadTarget {
                target: route.url(),
                why: "the host cannot be read",
            }
            .into());
        }
    };
    Ok(ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

/// Checks the target against the pass before the listener binds.
///
/// Module docs, "At start": one permitted address is enough, as for a
/// `CONNECT`. Asked as originated traffic would be (no off-pass relay) and counted
/// nowhere (`Gate::probe_address`); nothing is dialled. Returns the
/// target's addresses.
///
/// # Errors
///
/// [`StartRefused`].
pub async fn check_target<R: Resolve>(
    cx: &Cx,
    route: &ReverseRoute,
    gate: &Gate,
    resolver: &R,
) -> Result<Vec<SocketAddr>, StartRefused> {
    let addrs = addresses(cx, route, resolver).await?;
    let mut first_refusal = None;
    for addr in &addrs {
        match gate.probe_address(*addr, None, route.name()) {
            Ok(_) => return Ok(addrs),
            Err(refusal) => {
                first_refusal.get_or_insert(refusal);
            }
        }
    }
    Err(StartRefused::NotPermitted {
        target: route.url(),
        refusal: first_refusal
            .map_or_else(|| "it has no address".to_owned(), |refusal| refusal.line()),
    })
}

/// Refuses a target one of whose `addrs` is the bound `listener` (module
/// docs, "At start").
///
/// # Errors
///
/// [`StartRefused::OwnListener`].
pub fn refuse_own_listener(
    route: &ReverseRoute,
    addrs: &[SocketAddr],
    listener: SocketAddr,
) -> Result<(), StartRefused> {
    if addrs.iter().any(|addr| is_own_listener(*addr, &[listener])) {
        return Err(StartRefused::OwnListener {
            target: route.url(),
            listener,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use teapot_core::flow::{Headers, HttpVersion, RequestLine, Timing, WireBytes};

    use super::*;

    /// `(method, target, version, headers)`.
    type Case<'a> = (&'a str, &'a str, HttpVersion, &'a [(&'a str, &'a [u8])]);

    fn route(mode: &str, keep_host: bool) -> ReverseRoute {
        let mode: Mode = mode.parse().expect("mode");
        ReverseRoute::of_mode(&mode, keep_host)
            .expect("route")
            .expect("reverse")
    }

    /// `METHOD TARGET` with the `(name, value)` headers.
    fn req(method: &str, target: &str, version: HttpVersion, headers: &[(&str, &[u8])]) -> Request {
        let mut list = Headers::default();
        for (name, value) in headers {
            list.push(*name, value.to_vec());
        }
        Request {
            line: Some(RequestLine {
                method: WireBytes::from(method),
                target: WireBytes::from(target),
                version,
            }),
            headers: list,
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            // A fixed instant: no wall clock in engine sources.
            timing: Timing::starting(
                time::OffsetDateTime::from_unix_timestamp(1_900_000_000).expect("instant"),
            ),
        }
    }

    fn request(raw: &str) -> Request {
        let (line, rest) = raw.split_once("\r\n").expect("line");
        let mut parts = line.split(' ');
        let method = parts.next().expect("method");
        let target = parts.next().expect("target");
        let version = if parts.next() == Some("HTTP/1.0") {
            HttpVersion::Http10
        } else {
            HttpVersion::Http11
        };
        let headers: Vec<(&str, &[u8])> = rest
            .split("\r\n")
            .filter(|l| !l.is_empty())
            .map(|l| {
                let (n, v) = l.split_once(':').expect("header");
                (n, v.trim().as_bytes())
            })
            .collect();
        req(method, target, version, &headers)
    }

    fn hosts(request: &Request) -> Vec<String> {
        request
            .headers
            .get_all(b"host")
            .map(|h| String::from_utf8_lossy(h).into_owned())
            .collect()
    }

    #[test]
    fn the_port_defaults_by_scheme_and_the_host_names_a_port_only_when_it_is_not_the_default() {
        let r = route("reverse:https://App.Example.Test", false);
        assert_eq!(
            r.target(),
            &Destination {
                scheme: Scheme::Https,
                host: "app.example.test".to_owned(),
                port: 443
            }
        );
        assert_eq!(r.authority(), "app.example.test");
        assert_eq!(r.url(), "https://app.example.test");
        let r = route("reverse:http://127.0.0.1:8081", false);
        assert_eq!(r.target().port, 8081);
        assert_eq!(r.authority(), "127.0.0.1:8081");
        assert_eq!(
            r.leaf_name(),
            Some(LeafName::Ip("127.0.0.1".parse().expect("ip")))
        );
        let r = route("reverse:http://[::1]", false);
        assert_eq!(r.target().host, "::1");
        assert_eq!(r.target().port, 80);
        assert_eq!(r.authority(), "[::1]");
        assert!(
            ReverseRoute::of_mode(&Mode::Regular, false)
                .expect("ok")
                .is_none()
        );
    }

    #[test]
    fn every_host_is_replaced_by_the_targets_and_a_missing_one_is_added() {
        let r = route("reverse:http://127.0.0.1:8081", false);
        let got = r
            .route(&request(
                "GET /a?b HTTP/1.1\r\nHost: evil.test\r\nX: 1\r\nhost: other\r\n\r\n",
            ))
            .expect("routed");
        assert_eq!(hosts(&got.request), ["127.0.0.1:8081"]);
        assert_eq!(got.destination, *r.target());
        let line = got.request.line.as_ref().expect("line");
        assert_eq!(line.target.as_bytes(), b"/a?b", "origin-form kept");
        let cases: [Case<'_>; 4] = [
            ("GET", "/", HttpVersion::Http10, &[]),
            ("GET", "/", HttpVersion::Http11, &[("Host", b"")]),
            (
                "GET",
                "/",
                HttpVersion::Http11,
                &[("Host", b"\x7f\xffjunk:99999")],
            ),
            (
                "OPTIONS",
                "*",
                HttpVersion::Http11,
                &[("Host", b"teapot.invalid")],
            ),
        ];
        for (method, target, version, headers) in cases {
            let got = r
                .route(&req(method, target, version, headers))
                .expect(target);
            assert_eq!(hosts(&got.request), ["127.0.0.1:8081"], "{headers:?}");
        }
    }

    #[test]
    fn keep_host_keeps_the_clients_host_and_adds_the_targets_only_when_none() {
        let r = route("reverse:http://127.0.0.1:8081", true);
        let got = r
            .route(&request("GET / HTTP/1.1\r\nHost: vhost.test\r\n\r\n"))
            .expect("routed");
        assert_eq!(hosts(&got.request), ["vhost.test"]);
        assert_eq!(got.destination, *r.target(), "still the target");
        let asked = r.gate_destination(&got.request, r.target());
        assert_eq!(asked.host, "vhost.test");
        assert_eq!(asked.port, 8081);
        let moved = Destination {
            scheme: Scheme::Http,
            host: "moved.test".to_owned(),
            port: 80,
        };
        assert_eq!(
            r.gate_destination(&got.request, &moved),
            moved,
            "a stage moved it"
        );
        let got = r.route(&request("GET / HTTP/1.0\r\n\r\n")).expect("routed");
        assert_eq!(hosts(&got.request), ["127.0.0.1:8081"]);
        assert_eq!(r.gate_destination(&got.request, r.target()), *r.target());
        let plain = route("reverse:http://127.0.0.1:8081", false);
        assert_eq!(
            plain.gate_destination(&got.request, plain.target()),
            *plain.target()
        );
    }

    #[test]
    fn connect_and_proxy_forms_are_refused_with_the_reason() {
        let r = route("reverse:https://app.example.test", false);
        let connect = r
            .route(&request(
                "CONNECT evil.test:443 HTTP/1.1\r\nHost: evil.test:443\r\n\r\n",
            ))
            .expect_err("connect");
        assert!(matches!(connect, Refused::Connect { .. }));
        let text = connect.to_string();
        assert!(text.contains("not a forward proxy"), "{text}");
        assert!(text.contains("https://app.example.test"), "{text}");
        let absolute = r
            .route(&request(
                "GET http://evil.test/ HTTP/1.1\r\nHost: evil.test\r\n\r\n",
            ))
            .expect_err("absolute");
        assert!(
            matches!(absolute, Refused::AbsoluteForm { .. }),
            "{absolute}"
        );
        let authority = r
            .route(&request(
                "GET evil.test:80 HTTP/1.1\r\nHost: evil.test\r\n\r\n",
            ))
            .expect_err("authority");
        assert!(
            matches!(authority, Refused::NotOriginForm { .. }),
            "{authority}"
        );
    }

    #[test]
    fn the_client_side_names_are_left_out_of_the_judgement() {
        let facts = ConnectionFacts {
            client_tls: Some(teapot_core::flow::TlsFacts {
                version: "TLSv1_3".to_owned(),
                cipher: String::new(),
                sni: Some("localhost".to_owned()),
                alpn: None,
            }),
            ..ConnectionFacts::default()
        };
        assert_eq!(ReverseRoute::judged_facts(&facts).client_tls, None);
    }

    #[test]
    fn the_own_listener_is_refused() {
        let r = route("reverse:http://127.0.0.1:8080", false);
        let listener: SocketAddr = "127.0.0.1:8080".parse().expect("addr");
        let err = refuse_own_listener(&r, &[listener], listener).expect_err("loop");
        assert_eq!(err.code(), "loop-detected");
        let other: SocketAddr = "127.0.0.1:8081".parse().expect("addr");
        refuse_own_listener(&r, &[other], listener).expect("not a loop");
    }
}
