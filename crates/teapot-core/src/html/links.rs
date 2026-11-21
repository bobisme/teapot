//! Links: which elements, how a URL attribute is resolved, and what is
//! dropped.

use std::collections::HashSet;

use scraper::node::Element;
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

/// Why a URL attribute gave no link: `Scheme` (resolved, but not
/// `http`/`https`) or `Invalid` (did not parse, or too long).
pub(super) use crate::discover::JoinSkip as Skip;

/// Resolve one URL attribute: joined to `base`, `http` or `https` only,
/// fragment removed, at most [`MAX_URL_BYTES`]: core's one join rule,
/// [`crate::discover::join_http_raw`]. The `url` crate strips the leading
/// and trailing whitespace and the tabs and newlines inside that browsers
/// ignore, so `java\tscript:` is still `javascript:` and dropped.
pub(super) fn resolve(base: &Url, raw: &str) -> Result<Url, Skip> {
    crate::discover::join_http_raw(base, raw, MAX_URL_BYTES)
}

/// Bytes of link text kept ([`Link::text`]).
const MAX_LINK_TEXT_BYTES: usize = 256;
/// Nodes under one `<a>` looked at for its text, so a link wrapping a whole
/// page costs a constant.
const MAX_LINK_TEXT_NODES: usize = 256;

/// The text of a link for [`Link::text`]: an `<a>`'s descendant text (or
/// its `title`, or an image's `alt`, when it has none), an `<area>`'s
/// `alt`; whitespace collapsed, at most [`MAX_LINK_TEXT_BYTES`].
fn link_text<'a>(
    element: &'a Element,
    descendants: impl Iterator<Item = &'a Node>,
    name: &str,
) -> String {
    let mut raw = String::new();
    let mut alt: Option<&str> = None;
    if name == "a" {
        for child in descendants.take(MAX_LINK_TEXT_NODES) {
            match child {
                Node::Text(t) => {
                    raw.push_str(t);
                    raw.push(' ');
                }
                Node::Element(e) if e.name() == "img" && alt.is_none() => alt = e.attr("alt"),
                _ => {}
            }
            if raw.len() > MAX_LINK_TEXT_BYTES * 4 {
                break;
            }
        }
    }
    let mut out = String::new();
    collapse_into(&mut out, &raw);
    if out.is_empty() {
        let fallback = element
            .attr(if name == "area" { "alt" } else { "title" })
            .or(alt)
            .unwrap_or_default();
        collapse_into(&mut out, fallback);
    }
    if out.len() > MAX_LINK_TEXT_BYTES {
        out.truncate(out.floor_char_boundary(MAX_LINK_TEXT_BYTES));
    }
    out
}

/// `text`'s words appended to `out`, one space apart, stopping once `out`
/// holds [`MAX_LINK_TEXT_BYTES`].
fn collapse_into(out: &mut String, text: &str) {
    for word in text.split(is_ascii_space).filter(|w| !w.is_empty()) {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
        if out.len() >= MAX_LINK_TEXT_BYTES {
            break;
        }
    }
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
                let text = if matches!(source, LinkSource::Anchor | LinkSource::Area) {
                    link_text(e, node.descendants().skip(1).map(|n| n.value()), e.name())
                } else {
                    String::new()
                };
                out.links.push(Link {
                    url,
                    source,
                    rel: rel_tokens(rel),
                    text,
                });
            }
        }
    }
    out
}
