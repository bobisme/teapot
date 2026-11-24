//! The names a request would carry on the wire (plan 9.5).
//!
//! On a pass destination that lists names, every name a request puts on the
//! wire must be allowed, because they can differ and the weakest one reaches
//! the tenant. [`extract_names`] lists them all, each with its source and in
//! canonical form (`names::canonical`), and reports the disagreements between
//! them as [`Finding`]s the gate can act on. Pure: no I/O.
//!
//! # Sources
//!
//! | [`NameSource`] | Where it comes from |
//! |---|---|
//! | `ConnectAuthority` | `ConnectionFacts::connect_authority`, the tunnel's target |
//! | `ConnectTarget` | the target of a `CONNECT` request line itself |
//! | `ClientSni` | the server name the client sent to teapot (`client_tls.sni`) |
//! | `UpstreamSni` | the server name teapot sends upstream (`server_tls.sni`) |
//! | `HostHeader(i)` | every `Host` header, in order, `i` counting from 0 |
//! | `TargetAuthority` | the authority of an absolute-form target (`http://h:80/x`) |
//! | `H2Authority` | the exact outgoing HTTP/2 pseudo-header |
//!
//! A source that is present but cannot be read gives an entry with an
//! `Err`: it is never dropped and never "no name" (an IP literal is the only
//! thing that carries no name). The gate refuses a request with any `Err`
//! entry. An empty `Host` is an error (`Empty`), a missing one is a
//! [`Finding::MissingHost`]. Surrounding spaces and tabs of a header value
//! are trimmed (they are not part of the field value, RFC 9110 5.5); inside
//! the value nothing is tolerated.
//!
//! # Findings
//!
//! * [`Finding::HostHeadersDisagree`]: two `Host` headers whose outcomes
//!   differ after canonicalization (name against name, name against address,
//!   a readable one against an unreadable one). One header is the first and
//!   the other is not, so checking only the first would miss the second.
//!   Every `Host` is also in the list, so a named destination checks both.
//! * [`Finding::MissingHost`]: an HTTP/1.1 request with no `Host`.
//! * [`Finding::HostDisagrees`]: a readable `Host` that differs from another
//!   readable source: the absolute-form authority, the `CONNECT` authority or
//!   the client SNI.
//! * [`Finding::RequestLineUnreadable`]: no request line, so the version and
//!   target are unknown.
//!
//! A request target such as `//host/x`, which is origin-form for RFC 9112 but
//! which some servers read as having an authority, is not examined.

use serde::Serialize;

use super::canonical::{
    CanonicalName, NameError, WireHost, canonicalize_authority, canonicalize_server_name,
    spelled_canonically,
};
use crate::flow::{ConnectionFacts, HttpVersion, Request};

/// Where a wire name was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(tag = "source", content = "index", rename_all = "snake_case")]
#[non_exhaustive]
pub enum NameSource {
    /// The `CONNECT` authority recorded on the connection.
    ConnectAuthority,
    /// The target of a `CONNECT` request line.
    ConnectTarget,
    /// The TLS server name the client sent.
    ClientSni,
    /// The TLS server name teapot sends to the server.
    UpstreamSni,
    /// A `Host` header; the index counts `Host` headers from 0 in order.
    HostHeader(usize),
    /// The authority of an absolute-form request target.
    TargetAuthority,
    /// The exact outgoing HTTP/2 `:authority` pseudo-header.
    H2Authority,
}

impl NameSource {
    /// Short text for messages: `host header 2`, `sni`, ...
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::ConnectAuthority => "CONNECT authority".to_owned(),
            Self::ConnectTarget => "CONNECT target".to_owned(),
            Self::ClientSni => "client TLS server name".to_owned(),
            Self::UpstreamSni => "upstream TLS server name".to_owned(),
            // The first is "the Host header" in messages (bn-19hu); only a
            // second one needs its number.
            Self::HostHeader(0) => "Host header".to_owned(),
            Self::HostHeader(i) => format!("Host header {}", i + 1),
            Self::TargetAuthority => "absolute-form target authority".to_owned(),
            Self::H2Authority => "HTTP/2 :authority".to_owned(),
        }
    }
}

/// One name a request carries, with where it was and what it canonicalizes to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WireName {
    /// Where it was found.
    pub source: NameSource,
    /// The canonical host, or why it could not be read. An `Err` is a refusal
    /// for the gate, never "no name".
    pub host: Result<WireHost, NameError>,
    /// True for a name written other than its canonical form by more than
    /// ASCII letter case (a trailing dot, a full-stop variant, a Unicode
    /// spelling: `canonical::spelled_canonically`). False for an address
    /// and for an error. The gate refuses such a name on a destination that
    /// lists names (`name-not-canonical`, bn-nto).
    pub noncanonical: bool,
}

impl WireName {
    fn read(source: NameSource, raw: &[u8], authority: bool) -> Self {
        let host = if authority {
            canonicalize_authority(raw)
        } else {
            canonicalize_server_name(raw)
        };
        let noncanonical = matches!(&host, Ok(WireHost::Name(n)) if !spelled_canonically(raw, n));
        Self {
            source,
            host,
            noncanonical,
        }
    }
}

/// A disagreement or gap between sources that the gate can act on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "finding", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Finding {
    /// Two `Host` headers disagree after canonicalization. `first` and
    /// `second` are indexes into the `Host` headers. This is the case where
    /// checking only the first header lets the second reach another tenant.
    HostHeadersDisagree {
        /// Index of the first of the pair.
        first: usize,
        /// Index of a later one that differs from it.
        second: usize,
    },
    /// An HTTP/1.1 request without a `Host` header.
    MissingHost,
    /// A `Host` header differs from another readable source.
    HostDisagrees {
        /// Index of the `Host` header.
        host: usize,
        /// The source it differs from.
        with: NameSource,
    },
    /// The request line did not parse, so version and target are unknown.
    RequestLineUnreadable,
}

impl Finding {
    /// A stable code for logs and JSON.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::HostHeadersDisagree { .. } => "host-headers-disagree",
            Self::MissingHost => "missing-host",
            Self::HostDisagrees { .. } => "host-disagrees",
            Self::RequestLineUnreadable => "request-line-unreadable",
        }
    }

    /// True for a conflict between two names the request would carry, as
    /// opposed to something missing. The gate refuses a request with a
    /// conflict on a destination that lists names (each name is checked
    /// anyway; this says why in one line).
    #[must_use]
    pub const fn is_conflict(&self) -> bool {
        matches!(
            self,
            Self::HostHeadersDisagree { .. } | Self::HostDisagrees { .. }
        )
    }
}

/// Everything extracted from one request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Extraction {
    /// Every source found, in a fixed order: `CONNECT` authority, `CONNECT`
    /// target, client SNI, upstream SNI, `Host` headers in order, target
    /// authority.
    pub names: Vec<WireName>,
    /// Disagreements and gaps.
    pub findings: Vec<Finding>,
}

impl Extraction {
    /// Include the authority from the actual outgoing HTTP/2 header block.
    pub fn include_h2_authority(&mut self, authority: &[u8]) {
        self.names
            .push(WireName::read(NameSource::H2Authority, authority, true));
    }

    /// The distinct canonical names, sorted: what the gate asks hallpass about,
    /// once each.
    #[must_use]
    pub fn distinct_names(&self) -> Vec<&CanonicalName> {
        let mut out: Vec<&CanonicalName> = self
            .names
            .iter()
            .filter_map(|n| match &n.host {
                Ok(WireHost::Name(name)) => Some(name),
                _ => None,
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// True when some source is an IP literal: the gate must also ask with no
    /// name, which a named destination refuses with `name-required`.
    #[must_use]
    pub fn has_address(&self) -> bool {
        self.names
            .iter()
            .any(|n| matches!(n.host, Ok(WireHost::Address(_))))
    }

    /// The names written other than in canonical form by more than ASCII
    /// letter case ([`WireName::noncanonical`]), with their sources, in
    /// source order.
    pub fn noncanonical(&self) -> impl Iterator<Item = (NameSource, &CanonicalName)> {
        self.names.iter().filter_map(|n| match &n.host {
            Ok(WireHost::Name(name)) if n.noncanonical => Some((n.source, name)),
            _ => None,
        })
    }

    /// The sources that could not be read. Any of them is a refusal.
    pub fn errors(&self) -> impl Iterator<Item = (NameSource, &NameError)> {
        self.names
            .iter()
            .filter_map(|n| n.host.as_ref().err().map(|e| (n.source, e)))
    }

    /// True when nothing is wrong at all: every source readable, no finding.
    #[must_use]
    pub fn is_consistent(&self) -> bool {
        self.findings.is_empty() && self.errors().next().is_none()
    }
}

/// Lists every name `request` would put on the wire, given the connection it
/// travels on. See the module docs.
#[must_use]
pub fn extract_names(request: &Request, facts: &ConnectionFacts) -> Extraction {
    let mut names = Vec::new();
    let mut findings = Vec::new();

    if let Some(authority) = &facts.connect_authority {
        names.push(WireName::read(
            NameSource::ConnectAuthority,
            authority.as_bytes(),
            true,
        ));
    }

    let line = request.line.as_ref();
    if line.is_none() {
        findings.push(Finding::RequestLineUnreadable);
    }
    let is_connect = line.is_some_and(|l| l.method.as_bytes().eq_ignore_ascii_case(b"CONNECT"));
    if let Some(line) = line.filter(|_| is_connect) {
        names.push(WireName::read(
            NameSource::ConnectTarget,
            line.target.as_bytes(),
            true,
        ));
    }

    if let Some(sni) = facts.client_tls.as_ref().and_then(|t| t.sni.as_deref()) {
        names.push(WireName::read(NameSource::ClientSni, sni.as_bytes(), false));
    }
    if let Some(sni) = facts
        .server_tls
        .as_ref()
        .and_then(|t| t.facts.sni.as_deref())
    {
        names.push(WireName::read(
            NameSource::UpstreamSni,
            sni.as_bytes(),
            false,
        ));
    }

    let first_host = names.len();
    for (index, value) in request.headers.get_all(b"host").enumerate() {
        names.push(WireName::read(
            NameSource::HostHeader(index),
            trim_ows(value),
            true,
        ));
    }
    let host_count = names.len() - first_host;

    if let Some(authority) = line
        .filter(|_| !is_connect)
        .and_then(|l| target_authority(l.target.as_bytes()))
    {
        names.push(match authority {
            Ok(raw) => WireName::read(NameSource::TargetAuthority, raw, true),
            Err(e) => WireName {
                source: NameSource::TargetAuthority,
                host: Err(e),
                noncanonical: false,
            },
        });
    }

    if host_count == 0 && line.is_some_and(|l| l.version == HttpVersion::Http11) {
        findings.push(Finding::MissingHost);
    }

    host_findings(
        &names[first_host..first_host + host_count],
        &names,
        &mut findings,
    );

    Extraction { names, findings }
}

/// `HostHeadersDisagree` and `HostDisagrees` findings.
fn host_findings(hosts: &[WireName], all: &[WireName], findings: &mut Vec<Finding>) {
    // Each later `Host` is compared with the first one it can disagree with;
    // one finding per later header keeps the output bounded.
    if let Some((head, rest)) = hosts.split_first() {
        for (offset, other) in rest.iter().enumerate() {
            if other.host != head.host {
                findings.push(Finding::HostHeadersDisagree {
                    first: 0,
                    second: offset + 1,
                });
            }
        }
    }
    for (index, host) in hosts.iter().enumerate() {
        let Ok(host_value) = &host.host else { continue };
        for other in all {
            let comparable = matches!(
                other.source,
                NameSource::TargetAuthority
                    | NameSource::ConnectAuthority
                    | NameSource::ConnectTarget
                    | NameSource::ClientSni
            );
            if !comparable {
                continue;
            }
            if other.host.as_ref().is_ok_and(|v| v != host_value) {
                findings.push(Finding::HostDisagrees {
                    host: index,
                    with: other.source,
                });
            }
        }
    }
}

/// Strips spaces and tabs from both ends (optional white space of a field
/// value).
fn trim_ows(value: &[u8]) -> &[u8] {
    let is_ows = |b: &u8| *b == b' ' || *b == b'\t';
    let start = value.iter().position(|b| !is_ows(b)).unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|b| !is_ows(b))
        .map_or(start, |i| i + 1);
    &value[start..end]
}

/// The authority of a request target, when it has one.
///
/// `None` for origin-form (`/x`) and `*`. For an absolute-form target
/// (`scheme://authority/...`) the canonical authority, or its error. Any
/// other shape is an error, not "no authority": a target that is neither
/// recognized form could be read either way by a server. The authority is
/// returned as written, for `WireName::read`.
fn target_authority(target: &[u8]) -> Option<Result<&[u8], NameError>> {
    if target.first() == Some(&b'/') || target == b"*" {
        return None;
    }
    let Some(pos) = find_scheme_end(target) else {
        return Some(Err(NameError::TargetForm));
    };
    let rest = &target[pos + 3..];
    let end = rest
        .iter()
        .position(|b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    Some(Ok(&rest[..end]))
}

/// Index of the `:` of `scheme://` when the target starts with a valid scheme.
fn find_scheme_end(target: &[u8]) -> Option<usize> {
    let first = *target.first()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    let colon = target
        .iter()
        .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')))?;
    (target.get(colon..colon + 3) == Some(b"://")).then_some(colon)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::{Headers, RequestLine, Timing, TlsFacts, WireBytes};
    use proptest::prelude::*;
    use time::OffsetDateTime;

    fn request(method: &str, target: &str, version: &str, hosts: &[&str]) -> Request {
        let mut headers = Headers::default();
        headers.push("Accept", "*/*");
        for host in hosts {
            headers.push("Host", *host);
        }
        Request {
            line: Some(RequestLine {
                method: WireBytes::from(method),
                target: WireBytes::from(target),
                version: HttpVersion::from_bytes(version.as_bytes()),
            }),
            headers,
            body: None,
            trailers: None,
            raw_head: WireBytes::from(""),
            anomalies: Vec::new(),
            timing: Timing::starting(OffsetDateTime::UNIX_EPOCH),
        }
    }

    fn tls(sni: Option<&str>) -> TlsFacts {
        TlsFacts {
            version: "TLSv1_3".to_owned(),
            cipher: "TLS13_AES_128_GCM_SHA256".to_owned(),
            sni: sni.map(str::to_owned),
            alpn: None,
        }
    }

    fn facts(connect: Option<&str>, sni: Option<&str>) -> ConnectionFacts {
        ConnectionFacts {
            connect_authority: connect.map(WireBytes::from),
            client_tls: sni.map(|s| tls(Some(s))),
            ..ConnectionFacts::default()
        }
    }

    fn name_of(text: &str) -> Result<WireHost, NameError> {
        canonicalize_authority(text.as_bytes())
    }

    fn sources(e: &Extraction) -> Vec<NameSource> {
        e.names.iter().map(|n| n.source).collect()
    }

    #[test]
    fn plain_request_has_one_host_name() {
        let r = request("GET", "/x", "HTTP/1.1", &["App.Example.com:443"]);
        let e = extract_names(&r, &ConnectionFacts::default());
        assert_eq!(sources(&e), vec![NameSource::HostHeader(0)]);
        assert_eq!(e.names[0].host, name_of("app.example.com"));
        assert_eq!(e.findings.len(), 0);
        assert!(e.is_consistent());
        assert_eq!(e.distinct_names().len(), 1);
    }

    #[test]
    fn every_source_is_listed() {
        let r = request(
            "GET",
            "http://Target.example:8080/path?q=1",
            "HTTP/1.1",
            &["host1.example", "HOST2.example"],
        );
        let mut f = facts(Some("tunnel.example:443"), Some("sni.example"));
        f.server_tls = Some(crate::flow::ServerTls {
            facts: tls(Some("up.example")),
            chain: Vec::new(),
            verification: crate::flow::Verification::Skipped,
        });
        let e = extract_names(&r, &f);
        assert_eq!(
            sources(&e),
            vec![
                NameSource::ConnectAuthority,
                NameSource::ClientSni,
                NameSource::UpstreamSni,
                NameSource::HostHeader(0),
                NameSource::HostHeader(1),
                NameSource::TargetAuthority,
            ]
        );
        let got: Vec<String> = e.distinct_names().iter().map(ToString::to_string).collect();
        assert_eq!(
            got,
            [
                "host1.example",
                "host2.example",
                "sni.example",
                "target.example",
                "tunnel.example",
                "up.example"
            ]
        );
    }

    #[test]
    fn connect_request_target_is_a_source() {
        let r = request(
            "CONNECT",
            "Example.com:443",
            "HTTP/1.1",
            &["example.com:443"],
        );
        let e = extract_names(&r, &ConnectionFacts::default());
        assert_eq!(
            sources(&e),
            vec![NameSource::ConnectTarget, NameSource::HostHeader(0)]
        );
        assert!(e.is_consistent());
        let r = request("connect", "evil.example:443", "HTTP/1.1", &["good.example"]);
        let e = extract_names(&r, &ConnectionFacts::default());
        assert!(e.findings.contains(&Finding::HostDisagrees {
            host: 0,
            with: NameSource::ConnectTarget
        }));
    }

    #[test]
    fn two_hosts_that_disagree_are_reported_and_both_listed() {
        let r = request("GET", "/", "HTTP/1.1", &["good.example", "evil.example"]);
        let e = extract_names(&r, &ConnectionFacts::default());
        assert_eq!(
            e.findings,
            vec![Finding::HostHeadersDisagree {
                first: 0,
                second: 1
            }]
        );
        assert!(e.findings[0].is_conflict());
        let names: Vec<_> = e.distinct_names().iter().map(ToString::to_string).collect();
        assert_eq!(names, ["evil.example", "good.example"]);
        assert!(!e.is_consistent());
    }

    #[test]
    fn the_third_host_is_not_missed() {
        let r = request(
            "GET",
            "/",
            "HTTP/1.1",
            &["good.example", "GOOD.example.", "evil.example"],
        );
        let e = extract_names(&r, &ConnectionFacts::default());
        assert_eq!(
            e.findings,
            vec![Finding::HostHeadersDisagree {
                first: 0,
                second: 2
            }]
        );
    }

    #[test]
    fn hosts_that_differ_only_in_spelling_agree() {
        let r = request(
            "GET",
            "/",
            "HTTP/1.1",
            &[
                "bücher.example",
                "XN--BCHER-KVA.EXAMPLE.:443",
                "Bücher.Example",
            ],
        );
        let e = extract_names(&r, &ConnectionFacts::default());
        assert!(e.findings.is_empty(), "{:?}", e.findings);
        assert_eq!(e.distinct_names().len(), 1);
    }

    #[test]
    fn every_source_says_whether_it_wrote_the_canonical_spelling() {
        // Absolute form, a CONNECT authority and a client server name: each
        // source is judged on its own bytes, port and OWS aside.
        let r = request(
            "GET",
            "http://App.Example.:8080/x",
            "HTTP/1.1",
            &["  APP.example:8080 ", "app．example", "192.0.2.1."],
        );
        let e = extract_names(&r, &facts(Some("app.example:443"), Some("app.example.")));
        let flagged: Vec<NameSource> = e.noncanonical().map(|(s, _)| s).collect();
        assert_eq!(
            flagged,
            [
                NameSource::ClientSni,
                NameSource::HostHeader(1),
                NameSource::TargetAuthority
            ]
        );
        // An address (even with a trailing dot) and an error are never
        // flagged: the rule is about names.
        let addr = &e.names[e.names.len() - 2];
        assert_eq!(addr.source, NameSource::HostHeader(2));
        assert!(!addr.noncanonical);
        let bad = extract_names(
            &request("GET", "/", "HTTP/1.1", &["app%2eexample"]),
            &ConnectionFacts::default(),
        );
        assert_eq!(bad.noncanonical().count(), 0);
        assert_eq!(bad.errors().count(), 1);
        // A CONNECT target is judged too.
        let c = request("CONNECT", "bücher.example:443", "HTTP/1.1", &[]);
        let e = extract_names(&c, &ConnectionFacts::default());
        assert_eq!(
            e.noncanonical()
                .map(|(s, n)| (s, n.as_str()))
                .collect::<Vec<_>>(),
            [(NameSource::ConnectTarget, "xn--bcher-kva.example")]
        );
    }

    #[test]
    fn a_name_and_an_address_disagree() {
        let r = request("GET", "/", "HTTP/1.1", &["a.example", "192.0.2.1"]);
        let e = extract_names(&r, &ConnectionFacts::default());
        assert_eq!(
            e.findings,
            vec![Finding::HostHeadersDisagree {
                first: 0,
                second: 1
            }]
        );
        assert!(e.has_address());
    }

    #[test]
    fn a_host_that_cannot_be_read_is_an_error_entry_and_a_disagreement() {
        let r = request(
            "GET",
            "/",
            "HTTP/1.1",
            &["good.example", "evil.example..", ""],
        );
        let e = extract_names(&r, &ConnectionFacts::default());
        let errors: Vec<_> = e.errors().collect();
        assert_eq!(
            errors,
            vec![
                (NameSource::HostHeader(1), &NameError::TooManyTrailingDots),
                (NameSource::HostHeader(2), &NameError::Empty),
            ]
        );
        assert_eq!(e.findings.len(), 2);
        assert!(!e.is_consistent());
        // An unreadable host is never an address and never counted as no name.
        assert!(!e.has_address());
    }

    #[test]
    fn host_values_are_trimmed_of_spaces_and_tabs_only() {
        let r = request("GET", "/", "HTTP/1.1", &["  a.example \t"]);
        let e = extract_names(&r, &ConnectionFacts::default());
        assert_eq!(e.names[0].host, name_of("a.example"));
        let r = request("GET", "/", "HTTP/1.1", &["a .example"]);
        assert!(
            extract_names(&r, &ConnectionFacts::default())
                .errors()
                .next()
                .is_some()
        );
        let r = request("GET", "/", "HTTP/1.1", &["a.example\r\nHost: b.example"]);
        assert!(
            extract_names(&r, &ConnectionFacts::default())
                .errors()
                .next()
                .is_some()
        );
    }

    #[test]
    fn host_header_name_is_case_insensitive_and_exact() {
        let mut r = request("GET", "/", "HTTP/1.1", &[]);
        r.headers.push("hOsT", "a.example");
        r.headers.push("X-Host", "b.example");
        r.headers.push("Host ", "c.example");
        r.headers.push("Hostx", "d.example");
        let e = extract_names(&r, &ConnectionFacts::default());
        assert_eq!(sources(&e), vec![NameSource::HostHeader(0)]);
    }

    #[test]
    fn missing_host_on_http11_only() {
        let r = request("GET", "/", "HTTP/1.1", &[]);
        let e = extract_names(&r, &ConnectionFacts::default());
        assert_eq!(e.findings, vec![Finding::MissingHost]);
        assert_eq!(e.names.len(), 0);
        let r = request("GET", "/", "HTTP/1.0", &[]);
        assert_eq!(
            extract_names(&r, &ConnectionFacts::default())
                .findings
                .len(),
            0
        );
        // An absolute-form target stands in for the Host, but 1.1 still wants one.
        let r = request("GET", "http://a.example/", "HTTP/1.1", &[]);
        let e = extract_names(&r, &ConnectionFacts::default());
        assert_eq!(e.findings, vec![Finding::MissingHost]);
        assert_eq!(sources(&e), vec![NameSource::TargetAuthority]);
    }

    #[test]
    fn host_against_absolute_target_and_sni() {
        let r = request(
            "GET",
            "http://good.example/x",
            "HTTP/1.1",
            &["evil.example"],
        );
        let e = extract_names(&r, &ConnectionFacts::default());
        assert_eq!(
            e.findings,
            vec![Finding::HostDisagrees {
                host: 0,
                with: NameSource::TargetAuthority
            }]
        );
        let r = request("GET", "/x", "HTTP/1.1", &["evil.example"]);
        let e = extract_names(&r, &facts(None, Some("good.example")));
        assert_eq!(
            e.findings,
            vec![Finding::HostDisagrees {
                host: 0,
                with: NameSource::ClientSni
            }]
        );
        let e = extract_names(&r, &facts(Some("good.example:443"), None));
        assert_eq!(
            e.findings,
            vec![Finding::HostDisagrees {
                host: 0,
                with: NameSource::ConnectAuthority
            }]
        );
        let ok = request(
            "GET",
            "https://Good.example:443/x",
            "HTTP/1.1",
            &["good.example"],
        );
        assert!(
            extract_names(&ok, &facts(Some("good.example:443"), Some("GOOD.example")))
                .is_consistent()
        );
    }

    #[test]
    fn target_forms() {
        let t = |target: &str| {
            extract_names(
                &request("GET", target, "HTTP/1.1", &["a.example"]),
                &ConnectionFacts::default(),
            )
        };
        assert_eq!(t("/x").names.len(), 1);
        assert_eq!(t("*").names.len(), 1);
        for ok in [
            "http://a.example",
            "http://a.example/",
            "HTTP://A.example?x=1",
            "https://a.example#f",
            "ws://a.example:80/x",
            "http://[2001:db8::1]:80/x",
        ] {
            let e = t(ok);
            assert_eq!(e.names.len(), 2, "{ok}");
            assert!(e.names[1].host.is_ok(), "{ok}");
        }
        assert_eq!(
            t("http://[2001:db8::1]/").names[1].source,
            NameSource::TargetAuthority
        );
        for bad in [
            "http://user@a.example/",
            "http://a.example@evil.example/",
            "http://a.example\\@evil.example/",
            "http:///x",
            "http://",
            "http://a.example:99999/",
            "http://a b/",
            "a.example/x",
            "a.example",
            "http:/a.example/",
            "1http://a.example/",
            "",
        ] {
            let e = t(bad);
            assert_eq!(e.names.len(), 2, "{bad:?}");
            assert!(e.names[1].host.is_err(), "{bad:?}: {:?}", e.names[1]);
        }
    }

    #[test]
    fn userinfo_percent_and_nul_in_host_are_errors() {
        for bad in [
            "user@a.example",
            "a%2Eexample",
            "a\0b.example",
            "a.example:80@evil.example",
        ] {
            let r = request("GET", "/", "HTTP/1.1", &[bad]);
            let e = extract_names(&r, &ConnectionFacts::default());
            assert!(e.names[0].host.is_err(), "{bad:?}");
        }
    }

    #[test]
    fn bad_sni_is_an_error_entry() {
        let r = request("GET", "/", "HTTP/1.1", &["a.example"]);
        let e = extract_names(&r, &facts(None, Some("a.example:443")));
        assert_eq!(
            e.errors().next().map(|(s, _)| s),
            Some(NameSource::ClientSni)
        );
    }

    #[test]
    fn missing_request_line_is_a_finding() {
        let mut r = request("GET", "/", "HTTP/1.1", &["a.example"]);
        r.line = None;
        let e = extract_names(&r, &ConnectionFacts::default());
        assert_eq!(e.findings, vec![Finding::RequestLineUnreadable]);
        assert_eq!(sources(&e), vec![NameSource::HostHeader(0)]);
    }

    #[test]
    fn address_hosts_agree_across_spellings() {
        let r = request(
            "GET",
            "/",
            "HTTP/1.1",
            &["127.1", "2130706433:80", "0x7f.0.0.1"],
        );
        let e = extract_names(&r, &ConnectionFacts::default());
        assert_eq!(e.findings.len(), 0);
        assert!(e.has_address());
        assert_eq!(e.distinct_names().len(), 0);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]

        #[test]
        fn arbitrary_requests_never_panic(
            target in proptest::collection::vec(any::<u8>(), 0..300),
            hosts in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..300), 0..4),
            connect in proptest::option::of(proptest::collection::vec(any::<u8>(), 0..100)),
            sni in proptest::option::of(any::<String>()),
            method in prop_oneof![Just("GET"), Just("CONNECT"), Just("connect")],
        ) {
            let mut r = request(method, "/", "HTTP/1.1", &[]);
            if let Some(line) = r.line.as_mut() {
                line.target = WireBytes::from(target);
            }
            for h in hosts {
                r.headers.push("Host", h);
            }
            let mut f = facts(None, sni.as_deref());
            f.connect_authority = connect.map(WireBytes::from);
            let e = extract_names(&r, &f);
            // Every Host header is listed, readable or not.
            prop_assert_eq!(
                e.names.iter().filter(|n| matches!(n.source, NameSource::HostHeader(_))).count(),
                r.headers.count(b"host")
            );
        }

        #[test]
        fn two_hosts_with_different_names_always_report(
            a in "[a-z]{1,8}\\.example",
            b in "[a-z]{1,8}\\.example",
        ) {
            let r = request("GET", "/", "HTTP/1.1", &[&a, &b]);
            let e = extract_names(&r, &ConnectionFacts::default());
            let reported = e.findings.iter().any(|f| matches!(f, Finding::HostHeadersDisagree { .. }));
            prop_assert_eq!(reported, a != b);
            // Whatever the findings, both names are in the list to be checked.
            let listed = e.distinct_names();
            prop_assert!(listed.iter().any(|n| n.as_str() == a));
            prop_assert!(listed.iter().any(|n| n.as_str() == b));
        }
    }
}
