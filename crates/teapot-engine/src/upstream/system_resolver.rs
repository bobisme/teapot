//! Production `Resolve`: project pinned names first, then the system resolver
//! (which honours `/etc/hosts`, needed under playpen). Never on a lab path.
//!
//! [`SystemResolver`] is glibc's `getaddrinfo` through asupersync's
//! `net::lookup_all`, which runs the blocking lookup on the runtime's blocking
//! pool (or a thread of its own when there is no pool) and returns
//! `Interrupted` when the task is cancelled. Under playpen glibc reads the
//! sandbox's generated `/etc/hosts`, so pinned names resolve and an unpinned
//! one fails at once with `EAI_NONAME`, classified by
//! [`ResolveError::from_io`] as [`ResolveError::NoSuchName`] (spike 5).
//!
//! It only ever sees a canonical name (`teapot_core::names`), never an IP
//! literal: the connector dials a literal as the address it parsed to. As a
//! second line, a query that is not a canonical name (an address in any
//! spelling glibc would read as one, such as `127.1`) is refused here without
//! a lookup.
//!
//! [`production`] is what the engine uses: the project's `[hosts]` pins in
//! front ([`PinnedFirst`]), then this resolver. No answer is cached; the
//! connector asks per connection.
//!
//! Owner: bn-3as.

use std::io;
use std::net::IpAddr;

use asupersync::Cx;
use teapot_core::names::canonical::{WireHost, canonicalize_server_name};
use teapot_store::config::hosts::Hosts;

use super::resolve::{
    PinTable, PinnedFirst, Resolve, ResolveError, Resolved, Source, normalize_name,
};

/// Most addresses kept from one system answer.
pub const MAX_ANSWERS: usize = 64;

/// The system resolver (see the module docs).
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

/// The engine's resolver: pins, then the system.
pub type ProductionResolver = PinnedFirst<SystemResolver>;

/// The pin table of a project's `[hosts]` section.
#[must_use]
pub fn pin_table(hosts: &Hosts) -> PinTable {
    hosts
        .iter()
        .map(|(name, addrs)| (name.as_str().to_owned(), addrs.to_vec()))
        .collect()
}

/// The engine's resolver for a project: its pins in front of the system
/// resolver.
#[must_use]
pub fn production(hosts: &Hosts) -> ProductionResolver {
    PinnedFirst::new(pin_table(hosts), SystemResolver)
}

/// The query as a canonical name, or why it is not one.
fn checked_name(name: &str) -> Result<String, ResolveError> {
    let normal = normalize_name(name);
    match canonicalize_server_name(name.as_bytes()) {
        Ok(WireHost::Name(canonical)) if canonical.as_str() == normal => Ok(normal),
        _ => Err(ResolveError::Failed {
            name: name.to_owned(),
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a canonical host name; the connector dials addresses itself",
            ),
        }),
    }
}

/// Keeps the order, drops duplicates and returns whether the bounded list is
/// the complete distinct answer.
fn distinct(addrs: impl IntoIterator<Item = IpAddr>) -> (Vec<IpAddr>, bool) {
    let mut out: Vec<IpAddr> = Vec::new();
    for ip in addrs {
        if !out.contains(&ip) {
            if out.len() == MAX_ANSWERS {
                return (out, false);
            }
            out.push(ip);
        }
    }
    (out, true)
}

impl Resolve for SystemResolver {
    async fn resolve(&self, cx: &Cx, name: &str) -> Result<Resolved, ResolveError> {
        let name = checked_name(name)?;
        if cx.is_cancel_requested() {
            return Err(ResolveError::Cancelled { name });
        }
        // Port 0: only the addresses are used; the connector adds the port.
        match asupersync::net::lookup_all((name.clone(), 0_u16)).await {
            Ok(found) => {
                let (addrs, complete) = distinct(found.into_iter().map(|a| a.ip()));
                let answer = Resolved::new(name, Source::System, addrs)?;
                Ok(if complete {
                    answer
                } else {
                    answer.incomplete()
                })
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                Err(ResolveError::Cancelled { name })
            }
            Err(e) => Err(ResolveError::from_io(&name, e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    #[test]
    fn literals_and_numeric_spellings_are_never_looked_up() {
        for q in [
            "192.0.2.1",
            "127.1",
            "2130706433",
            "::1",
            "[::1]",
            "a b",
            "",
        ] {
            let err = checked_name(q).expect_err(q);
            assert!(matches!(err, ResolveError::Failed { .. }), "{q}");
        }
        assert_eq!(checked_name("App.Test.").expect("name"), "app.test");
    }

    #[test]
    fn answers_keep_order_without_duplicates() {
        assert_eq!(
            distinct([ip("192.0.2.2"), ip("192.0.2.1"), ip("192.0.2.2")]),
            (vec![ip("192.0.2.2"), ip("192.0.2.1")], true)
        );
        let sixty_four_loopbacks = (0..64_u8).map(|n| ip(&format!("127.0.0.{n}")));
        let (bounded, complete) = distinct(sixty_four_loopbacks.chain([ip("192.0.2.1")]));
        assert_eq!(bounded.len(), MAX_ANSWERS);
        assert!(!complete, "the 65th distinct answer must be explicit");
    }

    #[test]
    fn the_hosts_section_becomes_the_pin_table() {
        let hosts = Hosts::try_from_pins([("app.test", vec![ip("192.0.2.10"), ip("192.0.2.11")])])
            .expect("hosts");
        let table = pin_table(&hosts);
        assert_eq!(
            table.get("app.test"),
            Some(&[ip("192.0.2.10"), ip("192.0.2.11")][..])
        );
        assert_eq!(table.get("other.test"), None);
    }

    /// The real lookup, for a name every system has in `/etc/hosts`. Loopback
    /// only; no packet leaves the machine.
    #[test]
    fn localhost_resolves_through_the_system() {
        let rt = crate::runtime::build(crate::runtime::RuntimeSettings {
            workers: 1,
            platform_reactor: true,
        })
        .expect("runtime");
        let got = rt.runtime.block_on(async {
            let cx = Cx::current().expect("cx");
            SystemResolver.resolve(&cx, "localhost").await
        });
        let got = got.expect("localhost resolves");
        assert_eq!(got.source, Source::System);
        assert!(got.addrs.iter().all(IpAddr::is_loopback), "{got:?}");
    }
}
