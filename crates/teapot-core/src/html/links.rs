//! Links: which elements, how a URL attribute is resolved, and what is
//! dropped.

use std::collections::HashSet;

use scraper::{Html, Node};
use url::Url;

use super::{Limits, Link, LinkSource, Links, MAX_URL_BYTES};

/// `rel` tokens kept per link, and bytes per token.
const MAX_REL_TOKENS: usize = 16;
const MAX_REL_TOKEN_BYTES: usize = 64;

/// The first `<base href>` in tree order, resolved against the document URL
/// (WHATWG "frozen base URL"); the document URL when there is none, or it
/// does not parse, or it is `data:` or `javascript:`.
pub(super) fn base_url(html: &Html, url: &Url) -> Url {
    let href = html
        .tree
        .root()
        .descendants()
        .find_map(|node| match node.value() {
            Node::Element(e) if e.name() == "base" => e.attr("href"),
            _ => None,
        });
    match href.map(|h| url.join(h)) {
        Some(Ok(base)) if !matches!(base.scheme(), "data" | "javascript") => base,
        _ => url.clone(),
    }
}

/// Why a URL attribute gave no link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Skip {
    /// Resolved, but not `http`/`https`.
    Scheme,
    /// Did not parse, or too long.
    Invalid,
}

/// Resolve one URL attribute: joined to `base`, `http` or `https` only,
/// fragment removed. The `url` crate strips the leading and trailing
/// whitespace and the tabs and newlines inside that browsers ignore, so
/// `java\tscript:` is still `javascript:` and dropped.
// one join helper with discover::join_http (lead)
pub(super) fn resolve(base: &Url, raw: &str) -> Result<Url, Skip> {
    if raw.len() > MAX_URL_BYTES {
        return Err(Skip::Invalid);
    }
    let mut url = base.join(raw).map_err(|_| Skip::Invalid)?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(Skip::Scheme);
    }
    url.set_fragment(None);
    Ok(url)
}

/// The URL of a `<meta http-equiv=refresh>` content (WHATWG "shared
/// declarative refresh steps"): `5; url=/next`, `0;URL='/next'`, `3,/next`.
/// `None` when it only reloads the page or does not parse.
pub(super) fn refresh_url(content: &str) -> Option<&str> {
    let s = content.trim_start_matches(is_ascii_space);
    let digits = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    if digits == 0 {
        return None;
    }
    let s = s[digits..].trim_start_matches(is_ascii_space);
    let s = s.strip_prefix([';', ',']).unwrap_or(s);
    let s = s.trim_start_matches(is_ascii_space);
    if s.is_empty() {
        return None;
    }
    // An optional `url=` (any case, spaces around `=`).
    let s = match s.get(..3) {
        Some(head) if head.eq_ignore_ascii_case("url") => {
            let rest = s[3..].trim_start_matches(is_ascii_space);
            rest.strip_prefix('=')
                .map_or(s, |r| r.trim_start_matches(is_ascii_space))
        }
        _ => s,
    };
    let url = match s.chars().next() {
        Some(q @ ('"' | '\'')) => {
            let inner = &s[1..];
            inner.find(q).map_or(inner, |end| &inner[..end])
        }
        _ => s,
    };
    let url = url.trim_end_matches(is_ascii_space);
    (!url.is_empty()).then_some(url)
}

const fn is_ascii_space(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\x0C' | '\r' | ' ')
}

fn rel_tokens(rel: Option<&str>) -> Vec<String> {
    rel.map_or_else(Vec::new, |r| {
        r.split(is_ascii_space)
            .filter(|t| !t.is_empty() && t.len() <= MAX_REL_TOKEN_BYTES)
            .take(MAX_REL_TOKENS)
            .map(str::to_ascii_lowercase)
            .collect()
    })
}

/// Every link of the tree, in document order.
pub(super) fn links(html: &Html, base: &Url, limits: &Limits) -> Links {
    let mut out = Links::default();
    let mut seen: HashSet<(Url, LinkSource)> = HashSet::new();
    for node in html.tree.root().descendants() {
        let Node::Element(e) = node.value() else {
            continue;
        };
        let (raw, source, rel) = match e.name() {
            "a" => (e.attr("href"), LinkSource::Anchor, e.attr("rel")),
            "area" => (e.attr("href"), LinkSource::Area, e.attr("rel")),
            "link" => (e.attr("href"), LinkSource::LinkTag, e.attr("rel")),
            "iframe" | "frame" => (e.attr("src"), LinkSource::Frame, None),
            "script" => (e.attr("src"), LinkSource::Script, None),
            // An empty or absent action submits to the page itself: no new
            // link (the form is in `forms()`).
            "form" => (
                e.attr("action").filter(|a| !a.trim().is_empty()),
                LinkSource::FormAction,
                None,
            ),
            "meta"
                if e.attr("http-equiv")
                    .is_some_and(|h| h.trim().eq_ignore_ascii_case("refresh")) =>
            {
                (
                    e.attr("content").and_then(refresh_url),
                    LinkSource::MetaRefresh,
                    None,
                )
            }
            _ => continue,
        };
        let Some(raw) = raw else { continue };
        match resolve(base, raw) {
            Err(Skip::Scheme) => out.dropped_scheme += 1,
            Err(Skip::Invalid) => out.invalid += 1,
            Ok(url) => {
                if seen.contains(&(url.clone(), source)) {
                    continue;
                }
                if out.links.len() == limits.max_links {
                    out.truncated = true;
                    break;
                }
                seen.insert((url.clone(), source));
                out.links.push(Link {
                    url,
                    source,
                    rel: rel_tokens(rel),
                });
            }
        }
    }
    out
}
