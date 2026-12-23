//! Matching a request against a scope.
//!
//! [`Scope::check`] takes the request, the facts of the connection it travels
//! on and the destination teapot connects to, and is `Ok` only when **every**
//! name, every port, the scheme and the path are covered. The names are:
//!
//! - the destination host ([`ScopeSource::Destination`]): the name or
//!   address teapot opens the connection to. It is not on the wire, but it is
//!   where the bytes go, so a request whose `Host` is in scope and whose
//!   destination is not is out;
//! - every wire name bn-2mk extracts ([`crate::names::extract`]): the
//!   `CONNECT` authority and target, both TLS server names, every `Host`
//!   header, the absolute-form authority.
//!
//! Each must be matched by some entry, together with the request's scheme,
//! ports and path. So two `Host` headers that disagree are out of scope
//! unless both match; a name that cannot be read (user information, a
//! percent sign, two trailing dots, a bad port: [`NameError`]) is out, never
//! "no name"; an IP literal matches only an entry naming that address.
//!
//! Spelling does not change the answer: names are compared in canonical form,
//! so `Example.COM.`, `example.com:443` and `xn--` / Unicode spellings of one
//! name give the answer its canonical form gives. (Whether a non-canonical
//! spelling may be *sent* is the gate's `name-not-canonical` rule, bn-nto;
//! [`crate::names::extract::Extraction::noncanonical`] lists them.)
//!
//! # Ports
//!
//! The ports checked are the destination port and every port written in an
//! authority on the wire (`CONNECT`, `Host`, absolute form). An entry with a
//! port matches only when all of them are that port: `https://example.com`
//! (port 443) does not match a request to `example.com:8443`, nor a request
//! to port 443 that says `Host: example.com:8443`.
//!
//! # Paths
//!
//! The path is the request target up to `?` or `#`, of the target the origin
//! is sent: an absolute form is first turned into it, by the function the
//! serializer uses ([`TargetForm::for_origin`]). So an empty absolute-form
//! path is `/`, except that `OPTIONS https://host` is sent as `OPTIONS *` and
//! judged as that, also when an upstream proxy gets the absolute form (it
//! means the same). The path is read two ways: as written, and
//! percent-decoded; each with dot segments removed (RFC 3986 5.2.4). An
//! entry's glob must match both readings, so neither `/api/../admin` nor
//! `/api%2f..%2fadmin` is under `/api/*`. A request with no path (`CONNECT`,
//! `OPTIONS *`, no request line, a target that is not UTF-8) matches only an
//! entry whose glob matches every path (`/*`).
//!
//! # Empty scope
//!
//! Nothing is in scope; the refusal is [`Reason::EmptyScope`] and still names
//! the first host, so the fix (`teapot scope add <host>`) is one step.
//!
//! Property tests live here.

use std::borrow::Cow;

use serde::Serialize;

use super::Scope;
use super::entry::{ScopeEntry, explicit_port, host_text};
use crate::codec::head::TargetForm;
use crate::flow::{ConnectionFacts, Destination, Flow, Request, Scheme};
use crate::names::canonical::{NameError, WireHost, canonicalize_server_name};
use crate::names::extract::{Extraction, NameSource, extract_names};

/// Most bytes of a path looked at; a longer path is not read (no path).
pub const MAX_PATH_BYTES: usize = 64 * 1024;

/// Where a name the scope judged came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "from", content = "source", rename_all = "snake_case")]
pub enum ScopeSource {
    /// The destination host teapot connects to.
    Destination,
    /// A name on the wire.
    Wire(NameSource),
}

impl ScopeSource {
    /// Short text for messages: `destination`, `Host header 2`, ...
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Destination => "destination".to_owned(),
            Self::Wire(source) => source.describe(),
        }
    }
}

/// Why a request is out of scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "reason", content = "error", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Reason {
    /// The scope has no entries.
    EmptyScope,
    /// The request has no destination (a head too malformed to name one).
    NoDestination,
    /// A name could not be read.
    Unreadable(NameError),
    /// No entry covers the host at all.
    HostNotCovered,
    /// Some entry covers the host, but none with this scheme, port and path.
    NotCovered,
}

/// The refusal: why, and the first name it is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OutOfScope {
    /// Why.
    #[serde(flatten)]
    pub reason: Reason,
    /// Where the name came from; `None` only for [`Reason::NoDestination`]
    /// or an empty scope on a request with no name at all.
    pub source: Option<ScopeSource>,
    /// The host, when it could be read.
    pub host: Option<WireHost>,
    /// The scheme and port the request was going to; set for
    /// [`Reason::NotCovered`] when the narrow origin entry would cover the
    /// request, so the fix can be that entry. `None` when the request names
    /// more than one port: no one-port entry covers it.
    #[serde(skip)]
    pub origin: Option<(Scheme, u16)>,
}

impl OutOfScope {
    /// The stable code for refusals: `out-of-scope`.
    pub const CODE: &'static str = "out-of-scope";

    /// The entry that would let this name through. For a host no entry
    /// covers: the host alone, any scheme, port and path. For
    /// [`Reason::NotCovered`] (some entry covers the host, but not this
    /// scheme, port or path): the narrow one, `scheme://host:port`, so the fix
    /// does not open every other port, unless no such entry would let the
    /// request through (it names a second port), when it is the host alone.
    /// The fix always covers the refused name, so it is never an entry the
    /// scope already has. `None` when there is no readable host.
    #[must_use]
    pub fn fix(&self) -> Option<ScopeEntry> {
        let host = self.host.as_ref()?;
        Some(match (&self.reason, self.origin) {
            (Reason::NotCovered, Some((scheme, port))) => ScopeEntry::origin(host, scheme, port),
            _ => ScopeEntry::exact(host),
        })
    }

    /// The exact command that adds [`OutOfScope::fix`]:
    /// `teapot scope add <host>`. The same name may still be refused by the
    /// pass; scope only says what is interesting.
    #[must_use]
    pub fn advice(&self) -> Option<String> {
        self.fix().map(|e| e.add_command())
    }
}

// A hand-written impl: thiserror would read the `source` field as the cause.
impl std::error::Error for OutOfScope {}

impl std::fmt::Display for OutOfScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let what = match (&self.host, &self.source) {
            (Some(host), Some(source)) => format!("{} ({})", host_text(host), source.describe()),
            (None, Some(source)) => source.describe(),
            (Some(host), None) => host_text(host),
            (None, None) => "the request".to_owned(),
        };
        match &self.reason {
            Reason::EmptyScope => write!(f, "{what} is out of scope: the scope is empty"),
            Reason::NoDestination => write!(f, "the request has no destination to judge"),
            Reason::Unreadable(e) => write!(f, "{what} cannot be read: {e}"),
            Reason::HostNotCovered => write!(f, "{what} is out of scope"),
            Reason::NotCovered => write!(
                f,
                "{what} is in scope only for another scheme, port or path"
            ),
        }
    }
}

/// The parts of a request every entry is matched against.
struct Facts {
    scheme: Scheme,
    ports: Vec<u16>,
    /// As written and percent-decoded, dot segments removed; `None` for no
    /// path.
    paths: Option<[String; 2]>,
}

impl ScopeEntry {
    /// True when this entry covers `host` with the request's scheme, ports and
    /// path readings.
    fn covers(&self, host: &WireHost, facts: &Facts) -> bool {
        self.host().matches(host)
            && self.scheme().is_none_or(|s| s == facts.scheme)
            && self
                .port()
                .is_none_or(|p| facts.ports.iter().all(|&q| q == p))
            && facts.paths.as_ref().map_or_else(
                || self.path().matches_every_path(),
                |paths| paths.iter().all(|p| self.path().matches(p)),
            )
    }
}

impl Scope {
    /// Whether `request`, travelling on a connection with `facts` to
    /// `destination`, is in scope. See the module docs.
    ///
    /// # Errors
    ///
    /// [`OutOfScope`] for the first name (destination first, then wire names
    /// in [`extract_names`] order) that no entry covers.
    pub fn check(
        &self,
        request: &Request,
        facts: &ConnectionFacts,
        destination: Option<&Destination>,
    ) -> Result<(), OutOfScope> {
        // No destination is refused before any name is read.
        let extraction = if destination.is_some() {
            extract_names(request, facts)
        } else {
            Extraction::default()
        };
        self.check_extracted(request, facts, destination, &extraction)
    }

    /// [`Scope::check`] with the request's names already extracted.
    ///
    /// The caller read them once (`extraction` must be
    /// `extract_names(request, facts)`, the same request and facts) and the
    /// verdict is the same. The gate reads the names once for the pass, the
    /// spelling rule and this check.
    ///
    /// # Errors
    ///
    /// As [`Scope::check`].
    pub fn check_extracted(
        &self,
        request: &Request,
        facts: &ConnectionFacts,
        destination: Option<&Destination>,
        extraction: &Extraction,
    ) -> Result<(), OutOfScope> {
        let Some(destination) = destination else {
            return Err(OutOfScope {
                reason: Reason::NoDestination,
                source: None,
                host: None,
                origin: None,
            });
        };
        let mut names = vec![(
            ScopeSource::Destination,
            canonicalize_server_name(destination.host.as_bytes()),
        )];
        names.extend(
            extraction
                .names
                .iter()
                .map(|n| (ScopeSource::Wire(n.source), n.host.clone())),
        );
        if self.is_empty() {
            let (source, host) = names
                .into_iter()
                .find_map(|(s, h)| h.ok().map(|h| (s, h)))
                .map_or((None, None), |(s, h)| (Some(s), Some(h)));
            return Err(OutOfScope {
                reason: Reason::EmptyScope,
                source,
                host,
                origin: None,
            });
        }
        let facts = Facts {
            scheme: destination.scheme,
            ports: ports(request, facts, destination.port),
            paths: path_readings(request),
        };
        for (source, host) in names {
            let host = match host {
                Ok(host) => host,
                Err(e) => {
                    return Err(OutOfScope {
                        reason: Reason::Unreadable(e),
                        source: Some(source),
                        host: None,
                        origin: None,
                    });
                }
            };
            if self.entries().iter().any(|e| e.covers(&host, &facts)) {
                continue;
            }
            let (reason, origin) = if self.covers_host(&host) {
                // The narrow fix only when it would let this name through:
                // a request naming two ports (a `Host` port other than the
                // destination's) is covered by no single-port entry, so
                // its fix is the host alone, never an entry it already has.
                let narrow = (facts.scheme, destination.port);
                let covers = ScopeEntry::origin(&host, narrow.0, narrow.1).covers(&host, &facts);
                (Reason::NotCovered, covers.then_some(narrow))
            } else {
                (Reason::HostNotCovered, None)
            };
            return Err(OutOfScope {
                reason,
                source: Some(source),
                host: Some(host),
                origin,
            });
        }
        Ok(())
    }

    /// `in:scope` for a recorded flow: [`Scope::check`] on the request as
    /// received, its connection and its destination.
    #[must_use]
    pub fn contains_flow(&self, flow: &Flow) -> bool {
        self.check(&flow.request, &flow.connection, flow.destination.as_ref())
            .is_ok()
    }
}

/// The destination port and every port written in an authority on the wire.
fn ports(request: &Request, facts: &ConnectionFacts, destination: u16) -> Vec<u16> {
    let mut out = vec![destination];
    let mut add = |raw: &[u8]| {
        if let Some(p) = explicit_port(raw.trim_ascii())
            && !out.contains(&p)
        {
            out.push(p);
        }
    };
    if let Some(authority) = &facts.connect_authority {
        add(authority.as_bytes());
    }
    if let Some(line) = &request.line {
        let target = line.target.as_bytes();
        if line.method.as_bytes().eq_ignore_ascii_case(b"CONNECT") {
            add(target);
        } else if let Some(authority) = absolute_authority(target) {
            add(authority);
        }
    }
    for host in request.headers.get_all(b"host") {
        add(host);
    }
    out
}

/// The authority of an absolute-form target (`scheme://authority/...`).
fn absolute_authority(target: &[u8]) -> Option<&[u8]> {
    let colon = target.iter().position(|&b| b == b':')?;
    let scheme = &target[..colon];
    if scheme.is_empty()
        || !scheme[0].is_ascii_alphabetic()
        || !scheme
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let rest = target[colon..].strip_prefix(b"://")?;
    let end = rest
        .iter()
        .position(|b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

/// The path the origin is sent, as written and percent-decoded, each with
/// dot segments removed; `None` when it has none (see the module docs).
fn path_readings(request: &Request) -> Option<[String; 2]> {
    let line = request.line.as_ref()?;
    if line.method.as_bytes().eq_ignore_ascii_case(b"CONNECT") {
        return None;
    }
    let target = line.target.as_bytes();
    if target.len() > MAX_PATH_BYTES {
        return None;
    }
    let sent = if target.starts_with(b"/") {
        Cow::Borrowed(target)
    } else {
        let authority = absolute_authority(target)?;
        let start = target.windows(3).position(|w| w == b"://")? + 3 + authority.len();
        TargetForm::for_origin(line.method.as_bytes(), &target[start..])
    };
    // The whole target as received: an authority that is not UTF-8 is no
    // path either.
    std::str::from_utf8(target).ok()?;
    let path = std::str::from_utf8(&sent).ok()?;
    let path = path.split(['?', '#']).next().unwrap_or("");
    if !path.starts_with('/') {
        return None;
    }
    let decoded = percent_decode(path);
    Some([remove_dot_segments(path), remove_dot_segments(&decoded)])
}

/// `%XX` decoded; a `%` not followed by two hex digits stays as it is.
/// Bytes that are not UTF-8 after decoding become U+FFFD.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let (Some(h), Some(l)) = (
                bytes.get(i + 1).and_then(|b| hex(*b)),
                bytes.get(i + 2).and_then(|b| hex(*b)),
            )
        {
            out.push(h * 16 + l);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// RFC 3986 5.2.4 for a path that starts with `/`: `.` segments dropped,
/// `..` removes the segment before it (never above the root); a final `.` or
/// `..` leaves a trailing `/`.
fn remove_dot_segments(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut segments = path.split('/').skip(1).peekable();
    while let Some(segment) = segments.next() {
        let last = segments.peek().is_none();
        match segment {
            "." => {}
            ".." => {
                out.pop();
            }
            other => {
                out.push(other);
                continue;
            }
        }
        if last {
            out.push("");
        }
    }
    let mut joined = String::with_capacity(path.len());
    for segment in out {
        joined.push('/');
        joined.push_str(segment);
    }
    if joined.is_empty() {
        joined.push('/');
    }
    joined
}

#[cfg(test)]
mod tests;
