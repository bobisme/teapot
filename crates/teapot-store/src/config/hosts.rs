//! Section `hosts`: pinned names (`NAME = ADDR`).
//!
//! ```toml
//! [hosts]
//! "app.example.test" = "192.0.2.10"
//! "api.example.test" = ["192.0.2.11", "2001:db8::11"]
//! ```
//!
//! A pin fixes what a name resolves to for this project (plan 9.5, "Pinned
//! names"): the upstream connector looks here first and asks the system
//! resolver only for names that are not pinned. Under `--enforce` every pin is
//! also passed to playpen as `--host NAME=ADDR`.
//!
//! The rules, checked when the file is loaded (a bad pin stops the load, so
//! the engine never starts with a pin it would read differently from the
//! person):
//!
//! - A name is written in canonical form (`teapot_core::names`): lower case,
//!   no trailing dot, internationalized labels as `xn--`. `App.Example.Test`
//!   is refused with the spelling to use, so the file and every report show
//!   one spelling. Anything that canonicalizes to an IP address (`192.0.2.1`,
//!   `127.1`, `[::1]`) is not a name and is refused.
//! - Each name has 1 to [`MAX_ADDRS_PER_NAME`] addresses, no duplicates, in
//!   the order the connector tries them. An IPv4-mapped IPv6 address
//!   (`::ffff:192.0.2.1`) is refused with its IPv4 spelling, because the gate
//!   checks the IPv4 form and the file should say what is checked.
//! - At most [`MAX_PINS`] names.
//!
//! Owner: bn-3as (read). bn-2sh adds add, remove and list.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use teapot_core::names::canonical::{CanonicalName, NameError, WireHost, canonicalize_server_name};

use super::Section;

/// Most pinned names in one project. A hand-kept list is a few dozen; the
/// bound keeps a hostile `config.toml` from building a huge table.
pub const MAX_PINS: usize = 4096;
/// Most addresses pinned for one name.
pub const MAX_ADDRS_PER_NAME: usize = 16;

/// A pin that cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HostsError {
    /// The name is not a valid host name.
    #[error("pinned name `{name}` is not a valid host name: {reason}")]
    BadName {
        /// The name as written.
        name: String,
        /// Why.
        reason: NameError,
    },
    /// The name is an IP address: there is nothing to resolve.
    #[error("`{name}` is an IP address, not a name; an address needs no pin")]
    AddressAsName {
        /// The name as written.
        name: String,
    },
    /// The name is valid but not written in canonical form.
    #[error("pinned name `{name}` must be written as `{canonical}`")]
    NotCanonical {
        /// The name as written.
        name: String,
        /// The spelling to use.
        canonical: String,
    },
    /// No address for a name.
    #[error("pinned name `{name}` has no address")]
    NoAddresses {
        /// The name.
        name: String,
    },
    /// Too many addresses for one name.
    #[error("pinned name `{name}` has more than {MAX_ADDRS_PER_NAME} addresses")]
    TooManyAddresses {
        /// The name.
        name: String,
    },
    /// One address listed twice for a name.
    #[error("pinned name `{name}` lists {addr} twice")]
    DuplicateAddress {
        /// The name.
        name: String,
        /// The address.
        addr: IpAddr,
    },
    /// An IPv4-mapped IPv6 address.
    #[error("pinned name `{name}`: write {addr} as {canonical}")]
    MappedAddress {
        /// The name.
        name: String,
        /// The address as written.
        addr: IpAddr,
        /// Its IPv4 form.
        canonical: IpAddr,
    },
    /// More than [`MAX_PINS`] names.
    #[error("more than {MAX_PINS} pinned names")]
    TooManyPins,
}

/// Reads a pinned name: canonical form required, IP literals refused.
///
/// # Errors
///
/// [`HostsError::BadName`], [`HostsError::AddressAsName`] or
/// [`HostsError::NotCanonical`].
pub fn parse_pinned_name(name: &str) -> Result<CanonicalName, HostsError> {
    match canonicalize_server_name(name.as_bytes()) {
        Ok(WireHost::Name(canonical)) if canonical.as_str() == name => Ok(canonical),
        Ok(WireHost::Name(canonical)) => Err(HostsError::NotCanonical {
            name: name.to_owned(),
            canonical: canonical.as_str().to_owned(),
        }),
        Ok(_) => Err(HostsError::AddressAsName {
            name: name.to_owned(),
        }),
        // `[::1]` is refused by the server-name reader for its brackets; it
        // is still an address.
        Err(_) if name.starts_with('[') && name.ends_with(']') => Err(HostsError::AddressAsName {
            name: name.to_owned(),
        }),
        Err(reason) => Err(HostsError::BadName {
            name: name.to_owned(),
            reason,
        }),
    }
}

fn check_addrs(name: &CanonicalName, addrs: &[IpAddr]) -> Result<(), HostsError> {
    let owned = || name.as_str().to_owned();
    if addrs.is_empty() {
        return Err(HostsError::NoAddresses { name: owned() });
    }
    if addrs.len() > MAX_ADDRS_PER_NAME {
        return Err(HostsError::TooManyAddresses { name: owned() });
    }
    let mut seen = BTreeSet::new();
    for &addr in addrs {
        let canonical = addr.to_canonical();
        if canonical != addr {
            return Err(HostsError::MappedAddress {
                name: owned(),
                addr,
                canonical,
            });
        }
        if !seen.insert(addr) {
            return Err(HostsError::DuplicateAddress {
                name: owned(),
                addr,
            });
        }
    }
    Ok(())
}

/// Section `hosts`: canonical name to the addresses it is pinned to, in the
/// order given. Only valid pins can be held (see the module docs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawHosts", into = "RawHosts")]
pub struct Hosts {
    pins: BTreeMap<CanonicalName, Vec<IpAddr>>,
}

impl Section for Hosts {
    const NAME: &'static str = "hosts";

    fn check_range(&self) -> Result<(), String> {
        // Pins are validated while deserializing; nothing is left to check.
        Ok(())
    }
}

impl Hosts {
    /// Builds a validated table from `(name, addresses)` pairs.
    ///
    /// # Errors
    ///
    /// The first [`HostsError`]; a name given twice keeps the later pair.
    pub fn try_from_pins<N: AsRef<str>>(
        pins: impl IntoIterator<Item = (N, Vec<IpAddr>)>,
    ) -> Result<Self, HostsError> {
        let mut table = BTreeMap::new();
        for (name, addrs) in pins {
            let name = parse_pinned_name(name.as_ref())?;
            check_addrs(&name, &addrs)?;
            table.insert(name, addrs);
            if table.len() > MAX_PINS {
                return Err(HostsError::TooManyPins);
            }
        }
        Ok(Self { pins: table })
    }

    /// Every pin, by name.
    pub fn iter(&self) -> impl Iterator<Item = (&CanonicalName, &[IpAddr])> {
        self.pins.iter().map(|(n, a)| (n, a.as_slice()))
    }

    /// The addresses pinned for `name`.
    #[must_use]
    pub fn get(&self, name: &CanonicalName) -> Option<&[IpAddr]> {
        self.pins.get(name).map(Vec::as_slice)
    }

    /// Number of pinned names.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pins.len()
    }

    /// True when nothing is pinned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pins.is_empty()
    }
}

/// One address or a list, as written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum RawAddrs {
    One(IpAddr),
    Many(Vec<IpAddr>),
}

/// The section as TOML sees it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
struct RawHosts(BTreeMap<String, RawAddrs>);

impl TryFrom<RawHosts> for Hosts {
    type Error = HostsError;

    fn try_from(raw: RawHosts) -> Result<Self, HostsError> {
        if raw.0.len() > MAX_PINS {
            return Err(HostsError::TooManyPins);
        }
        Self::try_from_pins(raw.0.into_iter().map(|(name, addrs)| {
            let addrs = match addrs {
                RawAddrs::One(addr) => vec![addr],
                RawAddrs::Many(addrs) => addrs,
            };
            (name, addrs)
        }))
    }
}

impl From<Hosts> for RawHosts {
    fn from(hosts: Hosts) -> Self {
        Self(
            hosts
                .pins
                .into_iter()
                .map(|(name, mut addrs)| {
                    let raw = if addrs.len() == 1 {
                        RawAddrs::One(addrs.remove(0))
                    } else {
                        RawAddrs::Many(addrs)
                    };
                    (name.as_str().to_owned(), raw)
                })
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::config::{Config, ConfigError, SECTIONS};

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("test address")
    }

    fn load(text: &str) -> Result<Hosts, ConfigError> {
        Config::parse_with(Path::new("config.toml"), text, SECTIONS)?.section::<Hosts>()
    }

    #[test]
    fn one_address_or_a_list_in_order() {
        let hosts = load(
            "[hosts]\n\"app.example.test\" = \"192.0.2.10\"\n\
             \"api.example.test\" = [\"192.0.2.12\", \"2001:db8::11\", \"192.0.2.11\"]\n",
        )
        .expect("load");
        assert_eq!(hosts.len(), 2);
        let app = parse_pinned_name("app.example.test").expect("name");
        let api = parse_pinned_name("api.example.test").expect("name");
        assert_eq!(hosts.get(&app), Some(&[ip("192.0.2.10")][..]));
        assert_eq!(
            hosts.get(&api),
            Some(&[ip("192.0.2.12"), ip("2001:db8::11"), ip("192.0.2.11")][..])
        );
    }

    #[test]
    fn absent_section_is_empty() {
        assert!(load("").expect("load").is_empty());
    }

    #[test]
    fn round_trips_through_the_config_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("config.toml");
        let hosts = Hosts::try_from_pins([
            ("a.test", vec![ip("192.0.2.1")]),
            ("b.test", vec![ip("192.0.2.2"), ip("192.0.2.3")]),
        ])
        .expect("pins");
        let mut config = Config::load(&path).expect("load");
        config.set_section(&hosts).expect("set");
        config.save().expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("\"a.test\" = \"192.0.2.1\""), "{text}");
        let again = Config::load(&path).expect("reload");
        assert_eq!(again.section::<Hosts>().expect("hosts"), hosts);
    }

    #[test]
    fn bad_pins_stop_the_load_with_the_reason() {
        let cases = [
            (
                "\"App.Example.Test\" = \"192.0.2.1\"",
                "must be written as `app.example.test`",
            ),
            (
                "\"app.test.\" = \"192.0.2.1\"",
                "must be written as `app.test`",
            ),
            ("\"192.0.2.1\" = \"192.0.2.1\"", "is an IP address"),
            ("\"127.1\" = \"192.0.2.1\"", "is an IP address"),
            ("\"[::1]\" = \"192.0.2.1\"", "is an IP address"),
            (
                "\"*.example.test\" = \"192.0.2.1\"",
                "not a valid host name",
            ),
            ("\"a b.test\" = \"192.0.2.1\"", "not a valid host name"),
            ("\"a.test\" = []", "has no address"),
            (
                "\"a.test\" = [\"192.0.2.1\", \"192.0.2.1\"]",
                "lists 192.0.2.1 twice",
            ),
            (
                "\"a.test\" = \"::ffff:192.0.2.1\"",
                "write ::ffff:192.0.2.1 as 192.0.2.1",
            ),
            ("\"a.test\" = \"not-an-address\"", ""),
            ("\"a.test\" = 7", ""),
        ];
        for (line, want) in cases {
            let err = load(&format!("[hosts]\n{line}\n")).expect_err(line);
            let text = err.to_string();
            assert!(matches!(err, ConfigError::Section { .. }), "{line}: {text}");
            assert!(text.contains(want), "{line}: {text}");
        }
    }

    #[test]
    fn too_many_addresses_are_refused() {
        let addrs: Vec<IpAddr> = (1..=17).map(|n| ip(&format!("192.0.2.{n}"))).collect();
        assert_eq!(
            Hosts::try_from_pins([("a.test", addrs)]),
            Err(HostsError::TooManyAddresses {
                name: "a.test".to_owned()
            })
        );
    }

    #[test]
    fn internationalized_names_are_pinned_in_ascii_form() {
        assert!(matches!(
            parse_pinned_name("bücher.test"),
            Err(HostsError::NotCanonical { canonical, .. }) if canonical == "xn--bcher-kva.test"
        ));
        assert!(parse_pinned_name("xn--bcher-kva.test").is_ok());
        assert!(parse_pinned_name("_srv.single").is_ok());
        assert!(parse_pinned_name("localhost").is_ok());
    }
}
