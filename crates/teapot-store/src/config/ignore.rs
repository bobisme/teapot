//! Section `ignore-hosts`: hosts whose `CONNECT` tunnels are never intercepted.
//!
//! ```toml
//! ignore-hosts = ["pinned.example.com", "*.apple.com", "192.0.2.7", "2001:db8::7"]
//! ```
//!
//! A tunnel to a matching host is relayed untouched: no certificate is minted
//! and teapot takes no part in its TLS. Its target still goes through the
//! pass gate, and it is recorded as a TCP flow summary (plan 6.3 step 3).
//! Plain HTTP sent to the proxy for such a host is not a tunnel and is
//! proxied and recorded as usual: the list is about tunnels.
//!
//! An entry matches the canonical `CONNECT` host (`teapot_core::names`), by
//! the rules of the filter language's `host:` field (plan 6.4):
//!
//! - a name matches itself and its subdomains: `example.com` matches
//!   `example.com` and `api.example.com`, not `badexample.com`;
//! - an entry with `*` is a glob over the whole name (`*` is any run of
//!   characters), ASCII case-insensitive: `*.example.com` matches
//!   `api.example.com`, not `example.com`;
//! - an IP literal (`192.0.2.7`, `2001:db8::7` or `[2001:db8::7]`) matches
//!   that address only, when the `CONNECT` target is that address. A name
//!   never matches an address entry and an address never matches a name or a
//!   glob: what a name resolves to does not decide.
//!
//! The rules, checked when the section is read (a bad entry stops the load):
//! a name is written in canonical form (lower case, no trailing dot,
//! internationalized labels as `xn--`), as in `[hosts]`; an entry has no port
//! (the plan gives ports no role here); an IPv4-mapped IPv6 address is
//! refused with its IPv4 spelling; a glob holds only letters, digits, `-`,
//! `_`, `.` and `*`; at most [`MAX_ENTRIES`] entries.
//!
//! Owner: bn-1v0.

use std::net::{IpAddr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use teapot_core::filter::glob::Glob;
use teapot_core::names::canonical::{CanonicalName, NameError, WireHost, canonicalize_server_name};

use super::Applies::AtStart;
use super::{KeyInfo, Section};

/// Most entries. A hand-kept list is a few dozen; the bound keeps a hostile
/// `config.toml` from building a huge list that every `CONNECT` walks.
pub const MAX_ENTRIES: usize = 1024;

/// Longest entry, in bytes (a name is at most 253 characters).
const MAX_ENTRY_LEN: usize = 255;

/// An entry that cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IgnoreError {
    /// An empty entry.
    #[error("ignore-hosts: an entry is empty")]
    Empty,
    /// An entry over the length limit.
    #[error("ignore-hosts: an entry is longer than {MAX_ENTRY_LEN} bytes")]
    TooLong,
    /// An entry with a port.
    #[error("ignore-hosts: `{entry}` has a port; write the host alone")]
    Port {
        /// The entry as written.
        entry: String,
    },
    /// Not a host name, an address or a glob.
    #[error("ignore-hosts: `{entry}` is not a host name, an IP address or a glob: {reason}")]
    BadName {
        /// The entry as written.
        entry: String,
        /// Why.
        reason: NameError,
    },
    /// A name that is valid but not in canonical form.
    #[error("ignore-hosts: write `{entry}` as `{canonical}`")]
    NotCanonical {
        /// The entry as written.
        entry: String,
        /// The spelling to use.
        canonical: String,
    },
    /// An IPv4-mapped IPv6 address.
    #[error("ignore-hosts: write `{entry}` as `{canonical}`")]
    MappedAddress {
        /// The entry as written.
        entry: String,
        /// Its IPv4 form.
        canonical: IpAddr,
    },
    /// A glob with a character no canonical name has.
    #[error(
        "ignore-hosts: the glob `{entry}` may hold only lower-case letters, digits, `-`, `_`, \
         `.` and `*`"
    )]
    BadGlob {
        /// The entry as written.
        entry: String,
    },
    /// More than [`MAX_ENTRIES`] entries.
    #[error("ignore-hosts: more than {MAX_ENTRIES} entries")]
    TooMany,
}

/// One entry, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostPattern {
    /// A name: itself and its subdomains.
    Name(CanonicalName),
    /// A glob over the whole canonical name.
    Glob(Glob),
    /// One address (canonical: never IPv4-mapped).
    Address(IpAddr),
}

impl HostPattern {
    /// Reads one entry (module docs).
    ///
    /// # Errors
    ///
    /// The [`IgnoreError`] that says what to write instead.
    pub fn parse(entry: &str) -> Result<Self, IgnoreError> {
        if entry.is_empty() {
            return Err(IgnoreError::Empty);
        }
        if entry.len() > MAX_ENTRY_LEN {
            return Err(IgnoreError::TooLong);
        }
        let owned = || entry.to_owned();
        if entry.contains('*') {
            let allowed = |b: u8| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'-' | b'_' | b'.' | b'*')
            };
            if !entry.bytes().all(allowed) {
                return Err(IgnoreError::BadGlob { entry: owned() });
            }
            return Ok(Self::Glob(Glob::new(entry, true)));
        }
        if let Some(inner) = entry.strip_prefix('[') {
            let inner = inner
                .strip_suffix(']')
                .ok_or_else(|| IgnoreError::Port { entry: owned() })?;
            let ip: Ipv6Addr = inner.parse().map_err(|_| IgnoreError::BadName {
                entry: owned(),
                reason: NameError::BadBrackets,
            })?;
            return Self::address(entry, IpAddr::V6(ip));
        }
        match canonicalize_server_name(entry.as_bytes()) {
            Ok(WireHost::Name(name)) if name.as_str() == entry => Ok(Self::Name(name)),
            Ok(WireHost::Name(name)) => Err(IgnoreError::NotCanonical {
                entry: owned(),
                canonical: name.as_str().to_owned(),
            }),
            Ok(WireHost::Address(ip)) => Self::address(entry, ip),
            Ok(_) => Err(IgnoreError::BadName {
                entry: owned(),
                reason: NameError::Port,
            }),
            Err(NameError::Port) => Err(IgnoreError::Port { entry: owned() }),
            Err(reason) => Err(IgnoreError::BadName {
                entry: owned(),
                reason,
            }),
        }
    }

    fn address(entry: &str, ip: IpAddr) -> Result<Self, IgnoreError> {
        let canonical = ip.to_canonical();
        if canonical != ip {
            return Err(IgnoreError::MappedAddress {
                entry: entry.to_owned(),
                canonical,
            });
        }
        // Odd IPv4 spellings (`127.1`) read as addresses too; one spelling in
        // the file.
        if canonical.to_string() != entry && format!("[{canonical}]") != entry {
            return Err(IgnoreError::NotCanonical {
                entry: entry.to_owned(),
                canonical: canonical.to_string(),
            });
        }
        Ok(Self::Address(canonical))
    }

    /// True when `host` (canonical, as `teapot_core::names` gives it)
    /// matches.
    #[must_use]
    pub fn matches(&self, host: &WireHost) -> bool {
        match (self, host) {
            (Self::Name(entry), WireHost::Name(name)) => {
                let (entry, name) = (entry.as_str(), name.as_str());
                name == entry
                    || name
                        .strip_suffix(entry)
                        .is_some_and(|head| head.ends_with('.'))
            }
            (Self::Glob(glob), WireHost::Name(name)) => glob.matches(name.as_str()),
            (Self::Address(entry), WireHost::Address(ip)) => *entry == ip.to_canonical(),
            _ => false,
        }
    }
}

/// Section `ignore-hosts` as written in `config.toml`: a top-level array of
/// entries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct IgnoreHosts(pub Vec<String>);

impl Section for IgnoreHosts {
    const NAME: &'static str = "ignore-hosts";
    const KEYS: &'static [KeyInfo] = &[KeyInfo::new(
        "ignore-hosts",
        "string-list",
        Some("[]"),
        AtStart,
        "Hosts whose CONNECT tunnels are relayed untouched, up to 1024 entries: a name (and its subdomains), a *glob or an IP address",
    )];

    fn check_range(&self) -> Result<(), String> {
        self.patterns().map(drop).map_err(|e| e.to_string())
    }
}

impl IgnoreHosts {
    /// Every entry, read, in file order.
    ///
    /// # Errors
    ///
    /// The first bad entry, or [`IgnoreError::TooMany`].
    pub fn patterns(&self) -> Result<Vec<HostPattern>, IgnoreError> {
        if self.0.len() > MAX_ENTRIES {
            return Err(IgnoreError::TooMany);
        }
        self.0.iter().map(|e| HostPattern::parse(e)).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::config::{Config, ConfigError, SECTIONS};

    fn host(s: &str) -> WireHost {
        teapot_core::names::canonical::canonicalize_authority(s.as_bytes()).expect("host")
    }

    fn matches(entry: &str, h: &str) -> bool {
        HostPattern::parse(entry).expect(entry).matches(&host(h))
    }

    #[test]
    fn names_match_themselves_and_subdomains_only() {
        assert!(matches("example.com", "example.com"));
        assert!(matches("example.com", "API.Example.COM."));
        assert!(matches("example.com", "a.b.example.com"));
        assert!(!matches("example.com", "badexample.com"));
        assert!(!matches("example.com", "example.com.evil.test"));
        assert!(!matches("example.com", "xample.com"));
        assert!(!matches("api.example.com", "example.com"));
        assert!(!matches("example.com", "93.184.215.14"));
    }

    #[test]
    fn globs_cover_the_whole_name() {
        assert!(matches("*.example.com", "api.example.com"));
        assert!(!matches("*.example.com", "example.com"));
        assert!(matches("api*.example.com", "api2.example.com"));
        assert!(!matches("*.example.com", "192.0.2.1"));
        assert!(matches("*", "anything.test"));
        assert!(
            !matches("*", "192.0.2.1"),
            "a glob never matches an address"
        );
    }

    #[test]
    fn addresses_match_exactly() {
        assert!(matches("192.0.2.7", "192.0.2.7"));
        assert!(!matches("192.0.2.7", "192.0.2.70"));
        assert!(matches("2001:db8::7", "[2001:db8::7]"));
        assert!(matches("[2001:db8::7]", "[2001:db8::7]"));
        assert!(
            matches("192.0.2.7", "[::ffff:192.0.2.7]"),
            "mapped asks as v4"
        );
        assert!(!matches("192.0.2.7", "seven.example.test"));
    }

    #[test]
    fn bad_entries_say_what_to_write() {
        let err = |e: &str| HostPattern::parse(e).expect_err(e);
        assert_eq!(err(""), IgnoreError::Empty);
        assert!(matches!(err("example.com:443"), IgnoreError::Port { .. }));
        assert!(matches!(err("[::1]:443"), IgnoreError::Port { .. }));
        assert_eq!(
            err("Example.COM"),
            IgnoreError::NotCanonical {
                entry: "Example.COM".to_owned(),
                canonical: "example.com".to_owned()
            }
        );
        assert!(
            matches!(err("127.1"), IgnoreError::NotCanonical { canonical, .. } if canonical == "127.0.0.1")
        );
        assert!(matches!(
            err("::ffff:192.0.2.7"),
            IgnoreError::MappedAddress { .. }
        ));
        assert!(matches!(err("*.Example.com"), IgnoreError::BadGlob { .. }));
        assert!(matches!(err("a b.test"), IgnoreError::BadName { .. }));
        assert_eq!(err(&"a".repeat(300)), IgnoreError::TooLong);
    }

    #[test]
    fn the_section_loads_and_refuses_bad_entries() {
        let text = "ignore-hosts = [\"pinned.example.com\", \"*.apple.com\", \"192.0.2.7\"]\n";
        let config = Config::parse_with(Path::new("c.toml"), text, SECTIONS).expect("parse");
        let section = config.section::<IgnoreHosts>().expect("section");
        assert_eq!(section.patterns().expect("patterns").len(), 3);
        assert_eq!(
            Config::parse_with(Path::new("c.toml"), "", SECTIONS)
                .expect("empty")
                .section::<IgnoreHosts>()
                .expect("default"),
            IgnoreHosts::default()
        );
        let err = Config::parse_with(
            Path::new("c.toml"),
            "ignore-hosts = [\"a.test:443\"]\n",
            SECTIONS,
        )
        .expect_err("port");
        assert!(
            matches!(&err, ConfigError::Section { name, .. } if name == "ignore-hosts"),
            "{err}"
        );
        let many = IgnoreHosts(vec!["a.test".to_owned(); MAX_ENTRIES + 1]);
        assert_eq!(many.patterns(), Err(IgnoreError::TooMany));
    }
}
