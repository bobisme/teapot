//! Registrable domains using the bundled Public Suffix List (ICANN and private rules).

use std::collections::HashSet;
use std::sync::LazyLock;

use publicsuffix::{List, Psl as _};

const SNAPSHOT: &str = include_str!("public_suffix_list.dat");
static LIST: LazyLock<Option<SuffixList>> = LazyLock::new(|| SuffixList::parse(SNAPSHOT));

/// The upstream snapshot date (`YYYY-MM-DD`) from the bundled list's header.
#[must_use]
pub fn snapshot_date() -> Option<&'static str> {
    let version = SNAPSHOT
        .lines()
        .take_while(|line| line.is_empty() || line.starts_with("//"))
        .find_map(|line| line.strip_prefix("// VERSION: "))?;
    version.split_once('_').map(|(date, _)| date)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoSite {
    PublicSuffix,
    UnlistedSuffix,
}

/// The registrable domain of a canonical DNS name. An unlisted suffix or
/// unavailable list cannot authorize domain-wide credentials. The RFC 2606
/// names `.test` and `.example` use one label of suffix for local fixtures.
pub(crate) fn registrable_domain(name: &str) -> Result<&str, NoSite> {
    let suffix = LIST
        .as_ref()
        .and_then(|list| list.suffix(name))
        .ok_or(NoSite::UnlistedSuffix)?;
    let above = name
        .strip_suffix(suffix)
        .and_then(|prefix| prefix.strip_suffix('.'))
        .ok_or(NoSite::PublicSuffix)?;
    let label = above.rsplit('.').next().ok_or(NoSite::PublicSuffix)?;
    Ok(&name[name.len() - suffix.len() - label.len() - 1..])
}

/// Whether a legacy domain cookie has a known site and its setter could only
/// have come from that site. Old rows only record the Domain attribute.
pub(crate) fn legacy_domain_is_safe(name: &str) -> bool {
    registrable_domain(name).is_ok()
        && LIST
            .as_ref()
            .is_some_and(|list| !list.delegated.contains(name))
}

struct SuffixList {
    rules: List,
    delegated: HashSet<String>,
    wildcard_bases: HashSet<String>,
    exceptions: HashSet<String>,
}

impl SuffixList {
    fn parse(snapshot: &str) -> Option<Self> {
        let mut list = Self {
            rules: List::from_bytes(snapshot.as_bytes()).ok()?,
            delegated: HashSet::new(),
            wildcard_bases: HashSet::new(),
            exceptions: HashSet::new(),
        };
        for rule in snapshot
            .lines()
            .filter_map(|line| line.split_whitespace().next())
        {
            if rule.starts_with("//") {
                continue;
            }
            if let Some(exception) = rule.strip_prefix('!') {
                list.exceptions
                    .insert(idna::domain_to_ascii(exception).ok()?);
                continue;
            }
            let wildcard_base = rule.strip_prefix("*.");
            let name = idna::domain_to_ascii(wildcard_base.unwrap_or(rule)).ok()?;
            if wildcard_base.is_some() {
                list.wildcard_bases.insert(name.clone());
                list.delegated.insert(name.clone());
            }
            list.delegated
                .extend(ancestors(&name).skip(1).map(str::to_owned));
        }
        Some(list)
    }

    fn suffix<'a>(&self, name: &'a str) -> Option<&'a str> {
        let suffix = self.rules.suffix(name.as_bytes())?;
        // publicsuffix 2.3.0 can skip a wildcard when the corresponding exact
        // label has deeper rules but no rule of its own. Check longer wildcard
        // matches directly, with PSL exceptions still taking precedence.
        let longer_wildcard = ancestors(name)
            .take_while(|candidate| candidate.len() > suffix.as_bytes().len())
            .find(|candidate| {
                parent(candidate).is_some_and(|base| self.wildcard_bases.contains(base))
            });
        if let Some(wildcard) = longer_wildcard
            && !ancestors(name).any(|candidate| self.exceptions.contains(candidate))
        {
            return Some(wildcard);
        }
        let text = std::str::from_utf8(suffix.as_bytes()).ok()?;
        (suffix.is_known() || matches!(text, "example" | "test")).then_some(text)
    }
}

fn parent(name: &str) -> Option<&str> {
    name.split_once('.').map(|(_, parent)| parent)
}

fn ancestors(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), |name| parent(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_classifies_both_sections_and_uses_version_header() {
        assert_eq!(snapshot_date(), Some("2026-11-23"));
        for suffix in [
            "com",
            "co.uk",
            "github.io",
            "a.ck",
            "xn--55qx5d.cn",
            "r.cloud.int.apple",
            "tenant.r.cloud.int.apple",
        ] {
            assert_eq!(
                registrable_domain(suffix),
                Err(NoSite::PublicSuffix),
                "{suffix}"
            );
        }
        for (name, site) in [
            ("app.example.co.uk", "example.co.uk"),
            ("app.alice.github.io", "alice.github.io"),
            ("x.www.ck", "www.ck"),
            (
                "app.tenant.r.cloud.int.apple",
                "app.tenant.r.cloud.int.apple",
            ),
            ("app.example.test", "example.test"),
            ("x.app.example", "app.example"),
        ] {
            assert_eq!(registrable_domain(name), Ok(site));
        }
        for name in ["example.unlisted", "localhost", "app.localhost"] {
            assert_eq!(registrable_domain(name), Err(NoSite::UnlistedSuffix));
        }
        assert!(!legacy_domain_is_safe("amazonaws.com"));
        assert!(legacy_domain_is_safe("example.com"));
    }
}
