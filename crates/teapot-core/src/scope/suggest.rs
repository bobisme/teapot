//! The scope suggestion: candidate origins ranked from captured traffic
//! (plan 4; bn-1wd5).
//!
//! Pure ranking: the first navigated document host first, then hosts by
//! non-noise request count, plus hosts named by the pass (marked as such).
//! Each candidate is the exact origin, with "and its subdomains" as a
//! separate choice. A suggestion is never scope: gates read only the
//! confirmed scope (lead decision). The engine keeps the live snapshot
//! (`engine/scope_suggest.rs`) for view colouring and `in:suggested`.
//!
//! # What goes in
//!
//! [`Seen`] is what the store knows about traffic that is not noise (the
//! stored noise class decides: nothing is classified again here) and what the
//! pass names. [`rank`] orders it:
//!
//! 1. The first site: the origin of the first navigated document.
//! 2. The other origins by how many non-noise requests they carry, most
//!    first, ties by first sight.
//! 3. Hosts the pass names that traffic did not show, in pass order.
//!
//! An origin the confirmed scope covers already is left out and counted: it is
//! not an offer any more.
//!
//! # Example
//!
//! ```
//! use teapot_core::flow::Scheme;
//! use teapot_core::names::canonical::canonicalize_server_name;
//! use teapot_core::scope::Scope;
//! use teapot_core::scope::suggest::{OriginCount, Seen, Source, rank};
//!
//! let site = canonicalize_server_name(b"app.example.test")?;
//! let api = canonicalize_server_name(b"api.example.test")?;
//! let seen = Seen {
//!     first_site: Some((Scheme::Https, site.clone(), 443)),
//!     origins: vec![
//!         OriginCount { scheme: Scheme::Https, host: api, port: 443, flows: 9 },
//!         OriginCount { scheme: Scheme::Https, host: site, port: 443, flows: 3 },
//!     ],
//!     pass_hosts: Vec::new(),
//! };
//! let ranking = rank(&seen, &Scope::default());
//! assert_eq!(ranking.candidates[0].sources[0], Source::FirstSite);
//! assert_eq!(
//!     ranking.candidates[0].entry.add_command(),
//!     "teapot scope add https://app.example.test"
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! Owner: bn-1wd5.

use crate::flow::Scheme;
use crate::names::canonical::WireHost;
use crate::scope::{Scope, ScopeEntry};

/// Most candidates [`rank`] returns. A person reads a handful; the bound
/// keeps a project with thousands of hosts from making a huge answer.
pub const MAX_CANDIDATES: usize = 50;

/// Why a candidate is offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    /// The first navigated document came from this origin.
    FirstSite,
    /// Non-noise requests went to this origin.
    Traffic,
    /// The attached pass names this host (an informational `hostname` or a
    /// destination's `names`).
    Pass,
}

impl Source {
    /// The name used in JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FirstSite => "first-site",
            Self::Traffic => "traffic",
            Self::Pass => "pass",
        }
    }
}

/// Non-noise requests to one origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginCount {
    /// The scheme the flows used.
    pub scheme: Scheme,
    /// The destination host.
    pub host: WireHost,
    /// The destination port.
    pub port: u16,
    /// How many non-noise flows went there.
    pub flows: u64,
}

/// What the ranking reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Seen {
    /// The origin of the first navigated document that is not noise.
    pub first_site: Option<(Scheme, WireHost, u16)>,
    /// Every origin with non-noise traffic, in the order first seen.
    pub origins: Vec<OriginCount>,
    /// The hosts the attached pass names, in pass order, none twice.
    pub pass_hosts: Vec<WireHost>,
}

/// One offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The entry `teapot scope add` would write: the exact origin for a host
    /// traffic showed, the exact host for one only the pass named.
    pub entry: ScopeEntry,
    /// The host of `entry`.
    pub host: WireHost,
    /// The port of `entry`, when it names one.
    pub port: Option<u16>,
    /// Why it is offered, strongest first.
    pub sources: Vec<Source>,
    /// Non-noise flows that went to this origin.
    pub flows: u64,
}

impl Candidate {
    /// The separate choice that also covers the host's subdomains
    /// (`example.com --subdomains`), for a name. An address has no
    /// subdomains.
    #[must_use]
    pub fn subdomains_entry(&self) -> Option<ScopeEntry> {
        match &self.host {
            WireHost::Name(_) => ScopeEntry::exact(&self.host).with_subdomains().ok(),
            WireHost::Address(_) => None,
        }
    }
}

/// The ranked offers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ranking {
    /// Best first, at most [`MAX_CANDIDATES`].
    pub candidates: Vec<Candidate>,
    /// Origins left out because the confirmed scope covers them already.
    pub in_scope: usize,
    /// Candidates cut by [`MAX_CANDIDATES`].
    pub cut: usize,
}

/// True when some entry of `scope` covers the origin: the host, any path, and
/// the scheme and port when the entry names them.
fn covered(scope: &Scope, host: &WireHost, origin: Option<(Scheme, u16)>) -> bool {
    scope.entries().iter().any(|e| {
        e.host().matches(host)
            && e.path().matches_every_path()
            && origin.is_none_or(|(scheme, port)| {
                e.scheme().is_none_or(|s| s == scheme) && e.port().is_none_or(|p| p == port)
            })
    })
}

/// Orders `seen` into offers, leaving out what `scope` covers.
#[must_use]
pub fn rank(seen: &Seen, scope: &Scope) -> Ranking {
    // Traffic origins: most requests first; a stable sort keeps first sight
    // for ties.
    let mut origins: Vec<&OriginCount> = seen.origins.iter().collect();
    origins.sort_by_key(|o| std::cmp::Reverse(o.flows));
    let mut all: Vec<Candidate> = Vec::new();
    for o in origins {
        all.push(Candidate {
            entry: ScopeEntry::origin(&o.host, o.scheme, o.port),
            host: o.host.clone(),
            port: Some(o.port),
            sources: vec![Source::Traffic],
            flows: o.flows,
        });
    }
    // The first site leads; it is among the origins unless the caller gave
    // one traffic did not count.
    if let Some((scheme, host, port)) = &seen.first_site {
        let entry = ScopeEntry::origin(host, *scheme, *port);
        let at = all.iter().position(|c| c.entry == entry);
        let mut first = at.map_or_else(
            || Candidate {
                entry,
                host: host.clone(),
                port: Some(*port),
                sources: Vec::new(),
                flows: 0,
            },
            |i| all.remove(i),
        );
        first.sources.insert(0, Source::FirstSite);
        all.insert(0, first);
    }
    // The pass: mark a host traffic showed (its best-ranked origin), else
    // append it as an exact host.
    for host in &seen.pass_hosts {
        if let Some(c) = all.iter_mut().find(|c| &c.host == host) {
            if !c.sources.contains(&Source::Pass) {
                c.sources.push(Source::Pass);
            }
        } else {
            all.push(Candidate {
                entry: ScopeEntry::exact(host),
                host: host.clone(),
                port: None,
                sources: vec![Source::Pass],
                flows: 0,
            });
        }
    }
    let before = all.len();
    all.retain(|c| {
        let origin = match (c.entry.scheme(), c.entry.port()) {
            (Some(scheme), Some(port)) => Some((scheme, port)),
            _ => None,
        };
        !covered(scope, &c.host, origin)
    });
    let in_scope = before - all.len();
    let cut = all.len().saturating_sub(MAX_CANDIDATES);
    all.truncate(MAX_CANDIDATES);
    Ranking {
        candidates: all,
        in_scope,
        cut,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::names::canonical::canonicalize_server_name;

    fn host(text: &str) -> WireHost {
        canonicalize_server_name(text.as_bytes()).expect("host")
    }

    fn count(scheme: Scheme, name: &str, port: u16, flows: u64) -> OriginCount {
        OriginCount {
            scheme,
            host: host(name),
            port,
            flows,
        }
    }

    fn commands(ranking: &Ranking) -> Vec<String> {
        ranking
            .candidates
            .iter()
            .map(|c| c.entry.add_command())
            .collect()
    }

    #[test]
    fn the_first_site_leads_then_traffic_by_count() {
        let seen = Seen {
            first_site: Some((Scheme::Https, host("app.example.test"), 443)),
            origins: vec![
                count(Scheme::Https, "cdn.example.test", 443, 5),
                count(Scheme::Https, "app.example.test", 443, 2),
                count(Scheme::Https, "api.example.test", 443, 9),
                count(Scheme::Http, "old.example.test", 8080, 5),
            ],
            pass_hosts: Vec::new(),
        };
        let ranking = rank(&seen, &Scope::default());
        assert_eq!(
            commands(&ranking),
            [
                "teapot scope add https://app.example.test",
                "teapot scope add https://api.example.test",
                // Equal counts: first seen first.
                "teapot scope add https://cdn.example.test",
                "teapot scope add http://old.example.test:8080",
            ]
        );
        assert_eq!(
            ranking.candidates[0].sources,
            [Source::FirstSite, Source::Traffic]
        );
        assert_eq!(ranking.candidates[1].sources, [Source::Traffic]);
    }

    #[test]
    fn pass_hosts_are_marked_or_appended_and_subdomains_are_a_separate_choice() {
        let seen = Seen {
            first_site: None,
            origins: vec![count(Scheme::Https, "app.example.test", 443, 4)],
            pass_hosts: vec![host("app.example.test"), host("vpn.example.test")],
        };
        let ranking = rank(&seen, &Scope::default());
        assert_eq!(
            commands(&ranking),
            [
                "teapot scope add https://app.example.test",
                "teapot scope add vpn.example.test",
            ]
        );
        assert_eq!(
            ranking.candidates[0].sources,
            [Source::Traffic, Source::Pass]
        );
        assert_eq!(ranking.candidates[1].sources, [Source::Pass]);
        assert_eq!(ranking.candidates[1].flows, 0);
        let more = ranking.candidates[1].subdomains_entry().expect("a name");
        assert_eq!(
            more.add_command(),
            "teapot scope add vpn.example.test --subdomains"
        );
    }

    #[test]
    fn an_address_has_no_subdomains_choice() {
        let seen = Seen {
            first_site: None,
            origins: vec![count(Scheme::Http, "192.0.2.7", 80, 1)],
            pass_hosts: Vec::new(),
        };
        let ranking = rank(&seen, &Scope::default());
        assert_eq!(ranking.candidates.len(), 1);
        assert!(ranking.candidates[0].subdomains_entry().is_none());
    }

    #[test]
    fn what_scope_covers_is_left_out_and_counted() {
        let mut scope = Scope::default();
        scope
            .add(
                ScopeEntry::parse("example.test")
                    .expect("entry")
                    .with_subdomains()
                    .expect("sub"),
            )
            .expect("add");
        scope
            .add(ScopeEntry::parse("https://web.other.test").expect("entry"))
            .expect("add");
        let seen = Seen {
            first_site: Some((Scheme::Https, host("app.example.test"), 443)),
            origins: vec![
                count(Scheme::Https, "app.example.test", 443, 4),
                // The entry names the https origin; plain http is another.
                count(Scheme::Http, "web.other.test", 80, 2),
                count(Scheme::Https, "web.other.test", 443, 2),
                count(Scheme::Https, "third.test", 443, 1),
            ],
            pass_hosts: vec![host("db.example.test")],
        };
        let ranking = rank(&seen, &Scope::default());
        assert_eq!(ranking.in_scope, 0);
        let ranking = rank(&seen, &scope);
        assert_eq!(ranking.in_scope, 3);
        assert_eq!(
            commands(&ranking),
            [
                "teapot scope add http://web.other.test",
                "teapot scope add https://third.test",
            ]
        );
    }

    #[test]
    fn an_empty_input_offers_nothing_and_the_list_is_bounded() {
        assert_eq!(
            rank(&Seen::default(), &Scope::default()),
            Ranking::default()
        );
        let seen = Seen {
            first_site: None,
            origins: (0..MAX_CANDIDATES + 3)
                .map(|i| count(Scheme::Https, &format!("h{i}.example.test"), 443, 1))
                .collect(),
            pass_hosts: Vec::new(),
        };
        let ranking = rank(&seen, &Scope::default());
        assert_eq!(ranking.candidates.len(), MAX_CANDIDATES);
        assert_eq!(ranking.cut, 3);
    }
}
