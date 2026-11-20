//! `map-remote`: a new destination is a new request: scope, pass, the loop
//! guard (plan 6.2) and one allocator unit.
//!
//! [`apply`] sets the request's destination and makes the request say so:
//! the `Host` header becomes the new authority (the default port left out),
//! and an absolute-form target gets the new scheme and authority. Leaving the
//! old `Host` would put a name on the wire that is not the destination's,
//! which the gate refuses (`destination-disagrees`) and a server may route
//! by.
//!
//! What follows is the pipeline's and the proxy loop's, not this module's:
//! the driver sees the destination change (`EditScope::Destination`), so the
//! request is originated and spends a unit (`FlowProvenance::spends_unit`);
//! the gate checks scope and pass on the new destination at write time; the
//! connector's loop guard refuses teapot's own listeners
//! (`relay::loop_guard`), so a rule mapping to the proxy itself reaches
//! nothing.
//!
//! [`host_destination`] is the same reading for a header rule that changes
//! `Host` (treated as a destination change, `notes/m2-rules.md`).
//!
//! Owner: bn-g4f.

use teapot_core::flow::{Destination, Scheme, WireBytes};
use teapot_core::names::canonical::{WireHost, canonicalize_authority};

use crate::pipeline::stage::RequestEdit;

/// `host[:port]` for a `Host` header: brackets around IPv6, the port left
/// out when it is the scheme's default.
#[must_use]
pub fn authority(destination: &Destination) -> String {
    let host = if destination.host.contains(':') {
        format!("[{}]", destination.host)
    } else {
        destination.host.clone()
    };
    let default = match destination.scheme {
        Scheme::Https => 443,
        _ => 80,
    };
    if destination.port == default {
        host
    } else {
        format!("{host}:{}", destination.port)
    }
}

/// Sends the request to `to` (module docs).
pub fn apply(edit: &mut RequestEdit<'_>, to: &Destination) {
    let authority = authority(to);
    if let Some(line) = edit.line_mut() {
        let target = line.target.as_bytes();
        if let Some(at) = target.windows(3).position(|w| w == b"://") {
            let rest = &target[at + 3..];
            let path_at = rest
                .iter()
                .position(|b| matches!(b, b'/' | b'?' | b'#'))
                .unwrap_or(rest.len());
            let mut new = format!("{}://{authority}", to.scheme).into_bytes();
            new.extend_from_slice(&rest[path_at..]);
            line.target = WireBytes(new);
        }
    }
    edit.headers_mut().set(b"Host", authority.into_bytes());
    edit.set_destination(to.clone());
}

/// The destination a `Host` value names with `scheme`, or `None` when it
/// cannot be read (the gate then refuses the name).
#[must_use]
pub fn host_destination(value: &[u8], scheme: Scheme) -> Option<Destination> {
    let raw = value.trim_ascii();
    let host = match canonicalize_authority(raw).ok()? {
        WireHost::Name(name) => name.as_str().to_owned(),
        WireHost::Address(ip) => ip.to_canonical().to_string(),
        _ => return None,
    };
    let after = raw
        .iter()
        .rposition(|&b| b == b']')
        .map_or(raw, |close| &raw[close + 1..]);
    let port = match after.iter().rposition(|&b| b == b':') {
        Some(colon) => std::str::from_utf8(&after[colon + 1..])
            .ok()?
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)?,
        None => match scheme {
            Scheme::Https => 443,
            _ => 80,
        },
    };
    Some(Destination { scheme, host, port })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(scheme: Scheme, host: &str, port: u16) -> Destination {
        Destination {
            scheme,
            host: host.to_owned(),
            port,
        }
    }

    #[test]
    fn authorities() {
        assert_eq!(authority(&d(Scheme::Http, "a.test", 80)), "a.test");
        assert_eq!(authority(&d(Scheme::Https, "a.test", 80)), "a.test:80");
        assert_eq!(authority(&d(Scheme::Http, "::1", 8080)), "[::1]:8080");
        assert_eq!(
            host_destination(b" B.test:81 ", Scheme::Http),
            Some(d(Scheme::Http, "b.test", 81))
        );
        assert_eq!(
            host_destination(b"[::1]", Scheme::Https),
            Some(d(Scheme::Https, "::1", 443))
        );
        assert_eq!(host_destination(b"a b", Scheme::Http), None);
        assert_eq!(host_destination(b"a:0", Scheme::Http), None);
    }
}
