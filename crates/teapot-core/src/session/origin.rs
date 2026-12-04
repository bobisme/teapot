//! Origin patterns: where a session's credentials may go (lead, bn-39r3).
//!
//! A pattern is `scheme://host[:port]`: scheme `http` or `https`, the port
//! defaulting by scheme (80, 443), the host a name in canonical form
//! (`crate::names`: lower case, no trailing dot, `xn--` labels) or an IP
//! literal (IPv6 in brackets). A name may start with `*.` to match its
//! subdomains in the same registrable domain: `https://*.example.test`
//! matches `a.example.test` and `a.b.example.test`, excluding the base itself.
//!
//! Refused: a bare `*`, a wildcard over an IP literal, a `*` anywhere but a
//! whole first label, a path, query, fragment or user information, port 0,
//! and a wildcard whose base is a public suffix or under an unlisted suffix.
//!
//! Matching canonicalizes the destination with the same rules, so case and
//! one trailing dot make no difference; an IP literal matches only itself
//! (IPv4-mapped IPv6 as its IPv4 form), never a wildcard, and a name never
//! matches an address.

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::names::canonical::{WireHost, canonicalize_authority};
use crate::names::public_suffix::{NoSite, registrable_domain};

/// Longest pattern text, in bytes.
pub const MAX_ORIGIN_LEN: usize = 300;

/// Why an origin pattern was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("origin pattern {pattern:?} is not valid: {why}")]
pub struct OriginError {
    /// The pattern, cut to 64 characters.
    pub pattern: String,
    /// What is wrong.
    pub why: &'static str,
}

const WILDCARD_PUBLIC_SUFFIX: &str = "a wildcard cannot cover a public suffix";
const WILDCARD_UNLISTED_SUFFIX: &str =
    "a wildcard needs a registrable domain under a listed suffix";

impl OriginError {
    /// True when the bundled list refuses a wildcard that older versions
    /// allowed. Such a wildcard is discarded on session load.
    #[must_use]
    pub fn is_legacy_unsafe_wildcard(&self) -> bool {
        matches!(self.why, WILDCARD_PUBLIC_SUFFIX | WILDCARD_UNLISTED_SUFFIX)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Host {
    Name(String),
    /// Subdomains of the base name (strictly below it).
    Subdomains(String),
    Address(IpAddr),
}

/// One `scheme://host[:port]` pattern. Displays and serializes as its
/// canonical text (the port left out when it is the scheme's default).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OriginPattern {
    https: bool,
    host: Host,
    port: u16,
}

const fn default_port(https: bool) -> u16 {
    if https { 443 } else { 80 }
}

const fn scheme_is_https(scheme: &str) -> Option<bool> {
    if scheme.eq_ignore_ascii_case("https") {
        Some(true)
    } else if scheme.eq_ignore_ascii_case("http") {
        Some(false)
    } else {
        None
    }
}

/// Splits `host[:port]` / `[v6][:port]` into the host and the port text.
fn split_port(authority: &str) -> Option<(&str, Option<&str>)> {
    if authority.starts_with('[') {
        let close = authority.find(']')?;
        let (host, rest) = authority.split_at(close + 1);
        return match rest.strip_prefix(':') {
            Some(port) => Some((host, Some(port))),
            None if rest.is_empty() => Some((host, None)),
            None => None,
        };
    }
    match authority.matches(':').count() {
        0 => Some((authority, None)),
        1 => authority.split_once(':').map(|(h, p)| (h, Some(p))),
        _ => None, // unbracketed IPv6 is ambiguous with a port
    }
}

impl OriginPattern {
    /// Parses a pattern.
    ///
    /// # Errors
    ///
    /// [`OriginError`] as the module doc lists.
    pub fn parse(text: &str) -> Result<Self, OriginError> {
        let bad = |why| OriginError {
            pattern: crate::redact::cut_for_message(text, 64),
            why,
        };
        if text.len() > MAX_ORIGIN_LEN {
            return Err(bad("it is longer than 300 bytes"));
        }
        let (scheme, rest) = text
            .split_once("://")
            .ok_or_else(|| bad("it must be scheme://host[:port]"))?;
        let https =
            scheme_is_https(scheme).ok_or_else(|| bad("the scheme must be http or https"))?;
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.contains(['/', '?', '#', '@', '\\']) {
            return Err(bad(
                "it may not have a path, query, fragment or user information",
            ));
        }
        let (host, port) = split_port(authority).ok_or_else(|| bad("the port is not valid"))?;
        let port = match port {
            None => default_port(https),
            Some(p) if !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) => {
                match p.parse::<u16>() {
                    Ok(n) if n > 0 => n,
                    _ => return Err(bad("the port must be 1 to 65535")),
                }
            }
            Some(_) => return Err(bad("the port must be 1 to 65535")),
        };
        let (wildcard, host) = host
            .strip_prefix("*.")
            .map_or((false, host), |base| (true, base));
        if host.contains('*') {
            return Err(bad(
                "`*` is allowed only as a whole first label (`*.example.test`)",
            ));
        }
        let host = match canonicalize_authority(host.as_bytes()) {
            Ok(WireHost::Name(name)) => {
                let name = name.as_str().to_owned();
                if wildcard {
                    registrable_domain(&name).map_err(|err| {
                        // Single-label wildcards were already invalid in saved sessions.
                        if !name.contains('.') {
                            return bad("a wildcard needs a base with more than one label");
                        }
                        bad(match err {
                            NoSite::PublicSuffix => WILDCARD_PUBLIC_SUFFIX,
                            NoSite::UnlistedSuffix => WILDCARD_UNLISTED_SUFFIX,
                        })
                    })?;
                    Host::Subdomains(name)
                } else {
                    Host::Name(name)
                }
            }
            Ok(WireHost::Address(ip)) => {
                if wildcard {
                    return Err(bad("an IP address cannot have a wildcard"));
                }
                Host::Address(ip.to_canonical())
            }
            _ => return Err(bad("the host is not a valid name or address")),
        };
        Ok(Self { https, host, port })
    }

    /// True when a request to `scheme://host:port` matches. `host` is as on
    /// the wire, without the port (`Example.Test.`, `[::1]`, `192.0.2.1`);
    /// anything that does not canonicalize matches nothing.
    #[must_use]
    pub fn matches(&self, scheme: &str, host: &str, port: u16) -> bool {
        if scheme_is_https(scheme) != Some(self.https) || port != self.port {
            return false;
        }
        if host.len() > crate::names::canonical::MAX_INPUT_BYTES {
            return false;
        }
        match (canonicalize_authority(host.as_bytes()), &self.host) {
            (Ok(WireHost::Name(name)), Host::Name(want)) => name.as_str() == want,
            (Ok(WireHost::Name(name)), Host::Subdomains(base)) => {
                let name = name.as_str();
                name.len() > base.len() + 1
                    && name.ends_with(base.as_str())
                    && name.as_bytes()[name.len() - base.len() - 1] == b'.'
                    && registrable_domain(base)
                        .is_ok_and(|site| registrable_domain(name) == Ok(site))
            }
            (Ok(WireHost::Address(ip)), Host::Address(want)) => ip.to_canonical() == *want,
            _ => false,
        }
    }
}

impl fmt::Display for OriginPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.https { "https://" } else { "http://" })?;
        match &self.host {
            Host::Name(name) => f.write_str(name)?,
            Host::Subdomains(base) => write!(f, "*.{base}")?,
            Host::Address(IpAddr::V6(v6)) => write!(f, "[{v6}]")?,
            Host::Address(IpAddr::V4(v4)) => write!(f, "{v4}")?,
        }
        if self.port != default_port(self.https) {
            write!(f, ":{}", self.port)?;
        }
        Ok(())
    }
}

impl std::str::FromStr for OriginPattern {
    type Err = OriginError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for OriginPattern {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for OriginPattern {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn p(text: &str) -> OriginPattern {
        OriginPattern::parse(text).expect(text)
    }

    #[test]
    fn parse_and_display() {
        for (text, shown) in [
            ("https://App.Example.Test", "https://app.example.test"),
            ("https://app.example.test:443/", "https://app.example.test"),
            (
                "http://app.example.test:8080",
                "http://app.example.test:8080",
            ),
            ("HTTPS://*.Example.Test", "https://*.example.test"),
            ("http://127.0.0.1:9000", "http://127.0.0.1:9000"),
            ("https://[::1]", "https://[::1]"),
            ("https://[::ffff:192.0.2.1]", "https://192.0.2.1"),
            ("https://app.example.test.", "https://app.example.test"),
        ] {
            assert_eq!(p(text).to_string(), shown, "{text}");
            assert_eq!(p(shown), p(text));
        }
        for bad in [
            "",
            "*",
            "https://*",
            "https://*.com",
            "https://*.localhost",
            "https://*.192.0.2.1",
            "https://a.*.example.test",
            "https://a*.example.test",
            "ftp://example.test",
            "example.test",
            "https://example.test/path",
            "https://user@example.test",
            "https://example.test:0",
            "https://example.test:70000",
            "https://example.test:",
            "https://::1",
            "https://exa mple.test",
        ] {
            assert!(OriginPattern::parse(bad).is_err(), "{bad}");
        }
        let json = serde_json::to_string(&p("https://*.example.test:8443")).expect("json");
        assert_eq!(json, "\"https://*.example.test:8443\"");
        assert_eq!(
            serde_json::from_str::<OriginPattern>(&json).expect("back"),
            p("https://*.example.test:8443")
        );
        assert!(serde_json::from_str::<OriginPattern>("\"https://*.com\"").is_err());
    }

    #[test]
    fn matching() {
        let wild = p("https://*.example.test");
        assert!(wild.matches("https", "a.example.test", 443));
        assert!(wild.matches("HTTPS", "A.B.Example.Test.", 443));
        assert!(!wild.matches("https", "example.test", 443));
        assert!(!wild.matches("https", "badexample.test", 443));
        assert!(!wild.matches("http", "a.example.test", 443));
        assert!(!wild.matches("https", "a.example.test", 8443));
        let exact = p("http://app.example.test:8080");
        assert!(exact.matches("http", "APP.example.test", 8080));
        assert!(!exact.matches("http", "x.app.example.test", 8080));
        let ip = p("http://127.0.0.1:9000");
        assert!(ip.matches("http", "127.0.0.1", 9000));
        assert!(ip.matches("http", "[::ffff:127.0.0.1]", 9000));
        assert!(!ip.matches("http", "127.0.0.2", 9000));
        assert!(!ip.matches("http", "localhost", 9000));
        assert!(!p("https://example.test").matches("https", "a b", 443));
    }

    #[test]
    fn wildcards_stop_at_icann_and_private_suffix_boundaries() {
        for base in [
            "Co.UK.",
            "GiTHuB.IO",
            "公司.cn",
            "a.ck",
            "r.cloud.int.apple",
        ] {
            let pattern = format!("https://*.{base}");
            assert_eq!(
                OriginPattern::parse(&pattern).expect_err(&pattern).why,
                WILDCARD_PUBLIC_SUFFIX
            );
        }
        for base in ["foo.unlisted", "app.localhost"] {
            let pattern = format!("https://*.{base}");
            assert_eq!(
                OriginPattern::parse(&pattern).expect_err(&pattern).why,
                WILDCARD_UNLISTED_SUFFIX
            );
            assert!(p(&format!("https://{base}")).matches("https", base, 443));
        }
        let parent = p("https://*.amazonaws.com");
        assert!(parent.matches("https", "service.amazonaws.com", 443));
        assert!(!parent.matches("https", "tenant.s3.amazonaws.com", 443));
        let tenant = p("https://*.tenant.s3.amazonaws.com");
        assert!(tenant.matches("https", "app.tenant.s3.amazonaws.com", 443));
        assert!(!tenant.matches("https", "app.other.s3.amazonaws.com", 443));
        assert!(p("https://*.www.ck").matches("https", "sub.www.ck", 443));
        assert!(p("https://co.uk").matches("https", "co.uk", 443));
    }

    fn name() -> impl Strategy<Value = String> {
        "[a-z][a-z0-9]{0,5}(\\.[a-z][a-z0-9]{0,5}){1,3}"
    }

    proptest! {
        #[test]
        fn never_panics(text in ".{0,80}", host in ".{0,80}", port in any::<u16>()) {
            if let Ok(pattern) = OriginPattern::parse(&text) {
                let _ = pattern.matches("https", &host, port);
                // Display parses back to the same pattern.
                prop_assert_eq!(OriginPattern::parse(&pattern.to_string()), Ok(pattern));
            }
        }

        #[test]
        fn a_pattern_matches_its_own_literal_form(host in name(), https in any::<bool>(), port in 1u16..) {
            let scheme = if https { "https" } else { "http" };
            let pattern = OriginPattern::parse(&format!("{scheme}://{host}:{port}")).expect("valid");
            prop_assert!(pattern.matches(scheme, &host, port));
            prop_assert!(pattern.matches(scheme, &host.to_ascii_uppercase(), port));
            let dotted = format!("{host}.");
            prop_assert!(pattern.matches(scheme, &dotted, port));
            let sub = format!("x.{host}");
            prop_assert!(!pattern.matches(scheme, &sub, port));
            // The wildcard over it matches subdomains, never the name itself.
            let base = format!("{host}.test");
            let subdomain = format!("x.{base}");
            let wild = OriginPattern::parse(&format!("{scheme}://*.{base}:{port}")).expect("valid");
            prop_assert!(wild.matches(scheme, &subdomain, port));
            prop_assert!(!wild.matches(scheme, &base, port));
        }

        #[test]
        fn ip_literals_match_exactly(a in any::<[u8; 4]>(), b in any::<[u8; 4]>(), port in 1u16..) {
            let ip = std::net::Ipv4Addr::from(a);
            let other = std::net::Ipv4Addr::from(b);
            let pattern = OriginPattern::parse(&format!("https://{ip}:{port}")).expect("valid");
            prop_assert!(pattern.matches("https", &ip.to_string(), port));
            prop_assert_eq!(pattern.matches("https", &other.to_string(), port), a == b);
            let wild = format!("https://*.{ip}");
            prop_assert!(OriginPattern::parse(&wild).is_err());
        }
    }
}
