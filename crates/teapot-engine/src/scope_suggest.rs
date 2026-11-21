//! The engine's scope suggestion (plan 4; bn-1wd5).
//!
//! A snapshot of `teapot_core::scope::suggest`'s ranking, updated as flows
//! are captured and seeded from the pass's hostname hints. Used only for
//! view colouring and the `in:suggested` filter term: no gate reads it (a
//! suggestion authorizes nothing). bn-1wd5 adds its `EngineCtx` field under
//! its slot in `engine.rs`.
//!
//! # What is here
//!
//! - [`SuggestedHosts`], the snapshot: the hosts of the last ranking, behind
//!   one lock. `scope suggest` refreshes it each time it runs; a view reads
//!   [`SuggestedHosts::covers`]. Nothing in `gate/` imports this module, and a
//!   test in `tests/lab/scope_suggest.rs` proves that a send to a suggested
//!   host is refused as before.
//! - [`seen`], which turns what the store holds ([`Traffic`]) and the pass
//!   into the pure ranking's input.
//! - [`pass_names`] and [`pass_cover`], which read the pass offline: which
//!   hosts it names, and whether it can cover a host at all. Nothing here
//!   resolves a name: a destination that lists no names is judged by address
//!   when something is sent (`pass check` shows that), so offline it is not
//!   held against a host.
//!
//! Owner: bn-1wd5.

use std::sync::{Arc, PoisonError, RwLock};

use hallpass::Pass;
use teapot_core::flow::Scheme;
use teapot_core::names::canonical::{WireHost, canonicalize_server_name};
use teapot_core::scope::suggest::{OriginCount, Seen};
use teapot_store::query::{OriginTraffic, Traffic};

/// The hosts of the last suggestion: a read-only hint for views.
#[derive(Debug, Default)]
pub struct SuggestedHosts {
    hosts: RwLock<Arc<Vec<WireHost>>>,
}

impl SuggestedHosts {
    /// Replaces the snapshot with `hosts`.
    pub fn replace(&self, hosts: Vec<WireHost>) {
        *self.hosts.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(hosts);
    }

    /// The hosts in the snapshot.
    #[must_use]
    pub fn current(&self) -> Arc<Vec<WireHost>> {
        Arc::clone(&self.hosts.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// True when `host` is one the last suggestion named. This is a colour,
    /// never a permission.
    #[must_use]
    pub fn covers(&self, host: &WireHost) -> bool {
        self.current().iter().any(|h| h == host)
    }
}

/// The host as `scope add` reads it back.
#[must_use]
pub fn host_text(host: &WireHost) -> String {
    teapot_core::scope::entry::host_text(host)
}

fn origin_of(row: &OriginTraffic) -> Option<(Scheme, WireHost, u16)> {
    let scheme = row.scheme.parse::<Scheme>().ok()?;
    let host = canonicalize_server_name(row.host.as_bytes()).ok()?;
    (row.port != 0).then_some((scheme, host, row.port))
}

/// The ranking's input from the store's `traffic` and the hosts `pass_hosts`
/// the pass names. A stored host that is not a valid name is left out.
#[must_use]
pub fn seen(traffic: &Traffic, pass_hosts: Vec<WireHost>) -> Seen {
    let mut origins: Vec<OriginCount> = Vec::new();
    for row in &traffic.origins {
        let Some((scheme, host, port)) = origin_of(row) else {
            continue;
        };
        // Two stored spellings of one host are one origin.
        if let Some(same) = origins
            .iter_mut()
            .find(|o| o.scheme == scheme && o.host == host && o.port == port)
        {
            same.flows += row.flows;
        } else {
            origins.push(OriginCount {
                scheme,
                host,
                port,
                flows: row.flows,
            });
        }
    }
    Seen {
        first_site: traffic.first_site.as_ref().and_then(origin_of),
        origins,
        pass_hosts,
    }
}

/// The hosts `pass` names: each destination's `names`, then its `hostname`
/// hint, in pass order, none twice. Text that is not a host name is left out.
#[must_use]
pub fn pass_names(pass: &Pass) -> Vec<WireHost> {
    let mut out: Vec<WireHost> = Vec::new();
    for destination in &pass.destinations {
        let names = destination.names.iter().map(hallpass::HostName::as_str);
        for raw in names.chain(destination.hostname.as_deref()) {
            if let Ok(host) = canonicalize_server_name(raw.as_bytes())
                && !out.contains(&host)
            {
                out.push(host);
            }
        }
    }
    out
}

/// Whether the pass can cover a host, and for what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cover {
    /// Why no destination of the pass can cover the host (a refusal code and
    /// text); `None` when one can, or when only an address check at send time
    /// can say.
    pub refused: Option<String>,
    /// The pass can also cover the subdomains of the name: some destination
    /// lists no names, so it does not restrict them.
    pub subdomains: bool,
}

/// What `pass` says about `host` on `port` (`None`: any port), judged by
/// name, port and (for an address) network alone, with nothing resolved.
///
/// This mirrors the order of the gate's own refusals: a name must be listed
/// by a destination that lists names, or reach a destination that lists none;
/// an address must be inside a network that lists no names. The decision at
/// send time is still the gate's.
#[must_use]
pub fn pass_cover(pass: &Pass, host: &WireHost, port: Option<u16>) -> Cover {
    let port_ok = |d: &hallpass::Destination| port.is_none_or(|p| d.ports.contains(p));
    let unrestricted = |d: &hallpass::Destination| d.names.is_empty();
    let subdomains = matches!(host, WireHost::Name(_))
        && pass
            .destinations
            .iter()
            .any(|d| unrestricted(d) && port_ok(d));
    match host {
        WireHost::Name(name) => {
            let lists = |d: &hallpass::Destination| {
                unrestricted(d) || d.names.iter().any(|n| n.as_str() == name.as_str())
            };
            if pass.destinations.iter().any(|d| lists(d) && port_ok(d)) {
                return Cover {
                    refused: None,
                    subdomains,
                };
            }
            let refused = if pass.destinations.iter().any(lists) {
                format!(
                    "port-not-listed: the pass does not list port {} for {name}",
                    port.map_or_else(|| "?".to_owned(), |p| p.to_string())
                )
            } else {
                format!("name-not-listed: no destination of the pass lists the name {name}")
            };
            Cover {
                refused: Some(refused),
                subdomains: false,
            }
        }
        WireHost::Address(ip) => {
            let ip = ip.to_canonical();
            let inside: Vec<&hallpass::Destination> = pass
                .destinations
                .iter()
                .filter(|d| d.network.contains(ip))
                .collect();
            let refused = if inside.iter().any(|d| unrestricted(d) && port_ok(d)) {
                None
            } else if inside.iter().any(|d| unrestricted(d)) {
                Some(format!(
                    "port-not-listed: the pass does not list port {} for {ip}",
                    port.map_or_else(|| "?".to_owned(), |p| p.to_string())
                ))
            } else if inside.is_empty() {
                Some(format!(
                    "address-not-listed: no destination of the pass contains {ip}"
                ))
            } else {
                Some(format!(
                    "name-required: the pass lists names for the network of {ip}, and an address is no name"
                ))
            };
            Cover {
                refused,
                subdomains: false,
            }
        }
        // A kind of host this build does not know: nothing is offered for it.
        _ => Cover {
            refused: Some(
                "name-unreadable: the host is not one the pass can be asked about".to_owned(),
            ),
            subdomains: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &str = r#"format = 1
id = "t"
name = "t"

[approval]
owner = "Owner"
reference = "R"
operator = "op"
valid_from = "2020-01-01T00:00:00Z"
valid_until = "2099-01-01T00:00:00Z"
revoked = false

[[destination]]
label = "app"
address = "192.0.2.10"
protocol = "tcp"
ports = "443"
names = ["app.example.test", "api.example.test"]

[[destination]]
label = "plain"
address = "192.0.2.20"
protocol = "tcp"
ports = "80"
hostname = "hint.example.test"
"#;

    fn pass() -> Pass {
        Pass::parse(PASS).expect("pass")
    }

    fn host(text: &str) -> WireHost {
        canonicalize_server_name(text.as_bytes()).expect("host")
    }

    #[test]
    fn the_pass_names_are_read_in_order_with_hints_last_per_destination() {
        let names: Vec<String> = pass_names(&pass())
            .iter()
            .map(teapot_core::scope::ScopeEntry::exact)
            .map(|e| e.target_text())
            .collect();
        assert_eq!(
            names,
            ["app.example.test", "api.example.test", "hint.example.test"]
        );
    }

    #[test]
    fn cover_follows_names_ports_and_networks() {
        let pass = pass();
        // Listed by name on its port.
        let c = pass_cover(&pass, &host("app.example.test"), Some(443));
        assert_eq!(c.refused, None);
        // Subdomains: the only unrestricted destination takes port 80 only.
        assert!(!c.subdomains);
        assert!(pass_cover(&pass, &host("app.example.test"), Some(80)).subdomains);
        // The names destination does not list it and the open destination
        // takes port 80 only: the port is what is wrong.
        for port in [443, 8080] {
            let c = pass_cover(&pass, &host("evil.test"), Some(port));
            assert!(
                c.refused
                    .as_deref()
                    .is_some_and(|r| r.starts_with("port-not-listed")),
                "{c:?}"
            );
        }
        // With only the names destination, an unlisted name is not listed.
        let head = PASS
            .split("[[destination]]\nlabel = \"plain\"")
            .next()
            .expect("head");
        let only_names = Pass::parse(head).expect("pass");
        let c = pass_cover(&only_names, &host("evil.test"), Some(443));
        assert!(
            c.refused
                .as_deref()
                .is_some_and(|r| r.starts_with("name-not-listed")),
            "{c:?}"
        );
        // A name the open destination can take, on its port: no refusal.
        assert_eq!(
            pass_cover(&pass, &host("evil.test"), Some(80)).refused,
            None
        );
        // Addresses.
        let c = pass_cover(&pass, &host("192.0.2.10"), Some(443));
        assert!(
            c.refused
                .as_deref()
                .is_some_and(|r| r.starts_with("name-required")),
            "{c:?}"
        );
        assert_eq!(
            pass_cover(&pass, &host("192.0.2.20"), Some(80)).refused,
            None
        );
        let c = pass_cover(&pass, &host("192.0.2.20"), Some(81));
        assert!(
            c.refused
                .as_deref()
                .is_some_and(|r| r.starts_with("port-not-listed")),
            "{c:?}"
        );
        let c = pass_cover(&pass, &host("198.51.100.1"), None);
        assert!(
            c.refused
                .as_deref()
                .is_some_and(|r| r.starts_with("address-not-listed")),
            "{c:?}"
        );
    }

    #[test]
    fn the_snapshot_is_a_hint_that_replaces_whole() {
        let snapshot = SuggestedHosts::default();
        assert!(!snapshot.covers(&host("a.example.test")));
        snapshot.replace(vec![host("a.example.test")]);
        assert!(snapshot.covers(&host("a.example.test")));
        assert!(!snapshot.covers(&host("b.example.test")));
        snapshot.replace(Vec::new());
        assert!(!snapshot.covers(&host("a.example.test")));
    }

    #[test]
    fn stored_rows_become_origins_and_bad_hosts_are_dropped() {
        let row = |scheme: &str, host: &str, port: u16, flows: u64| OriginTraffic {
            scheme: scheme.to_owned(),
            host: host.to_owned(),
            port,
            flows,
        };
        let traffic = Traffic {
            first_site: Some(row("https", "App.Example.test", 443, 1)),
            origins: vec![
                row("https", "App.Example.test", 443, 2),
                row("https", "app.example.test", 443, 3),
                row("gopher", "x.test", 70, 4),
                row("https", "bad host", 443, 4),
                row("https", "zero.test", 0, 4),
            ],
        };
        let seen = seen(&traffic, Vec::new());
        assert_eq!(seen.origins.len(), 1);
        assert_eq!(seen.origins[0].flows, 5);
        assert_eq!(
            seen.first_site.map(|(_, h, p)| (h, p)),
            Some((host("app.example.test"), 443))
        );
    }
}
