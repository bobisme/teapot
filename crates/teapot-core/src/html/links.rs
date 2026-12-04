//! Links: which elements, how a URL attribute is resolved, and what is
//! dropped.

use std::collections::{HashMap, HashSet};

use scraper::node::Element;
use scraper::{ElementRef, Html, Node};
use url::Url;

use super::names::Names;
use super::{Limits, Link, LinkSource, Links, MAX_URL_BYTES, Refusal};
use crate::crawl::Avoid;

/// `rel` tokens kept per link, and bytes per token.
const MAX_REL_TOKENS: usize = 16;
const MAX_REL_TOKEN_BYTES: usize = 64;

/// The first `<base href>` in tree order, resolved against the document URL
/// (WHATWG "frozen base URL"); the document URL when there is none, or it
/// does not parse, or it is not `http` or `https` (a crawler only follows
/// those, so a `data:`, `javascript:` or `ftp:` base would drop every link).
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
        Some(Ok(base)) if matches!(base.scheme(), "http" | "https") => base,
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

/// Bytes of link text kept for display ([`Link::text`]).
const MAX_LINK_TEXT_BYTES: usize = 256;
/// Bytes of the texts of the repeats of one link's destination kept
/// ([`Link::other_texts`]); more makes the link `text_cut`.
const MAX_OTHER_TEXT_BYTES: usize = 64 * 1024;
/// Nodes under one `<a>` looked at for its display text.
const MAX_LINK_TEXT_NODES: usize = 256;

/// The display text of a link for [`Link::text`]: an `<a>`'s descendant
/// text (else its `title`, else an image's `alt`), an `<area>`'s `alt`;
/// whitespace collapsed, at most [`MAX_LINK_TEXT_BYTES`]. What the avoid
/// matcher reads is not this: it is [`super::names::Names::of`], the whole
/// set of label sources.
fn display_text<'a>(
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
    out.truncate(out.floor_char_boundary(MAX_LINK_TEXT_BYTES));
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

/// Judges a link past the retention cap (module doc): a refusal is kept.
fn judge_past_cap(
    out: &mut Links,
    listed: &mut HashSet<Url>,
    (html, names, avoid): (&Html, &Names, Option<&Avoid>),
    element: Option<ElementRef<'_>>,
    url: Url,
    source: LinkSource,
) {
    let Some(avoid) = avoid else { return };
    // Past the bound the page is incomplete whatever follows: no more
    // naming and matching.
    if out.refusals_cut {
        return;
    }
    let rule = if matches!(source, LinkSource::Anchor | LinkSource::Area)
        && let Some(er) = element
    {
        let name = names.of(html, er);
        avoid.link_hit(&url, &name.text, name.cut, name.unresolved)
    } else {
        avoid.link_hit(&url, "", false, false)
    };
    if let Some(rule) = rule
        && listed.insert(url.clone())
    {
        out.add_refusal(Refusal {
            method: crate::crawl::Method::Get,
            url,
            body: None,
            rule,
            form: false,
        });
    }
}

/// The text of a repeat of `first`'s destination, held with the first's up
/// to a cap (`held` is the running byte count): constant work.
fn repeat_text(first: &mut Link, held: &mut usize, name: super::names::Name) {
    first.text_cut |= name.cut;
    first.text_unresolved |= name.unresolved;
    super::work(1);
    if *held + name.text.len() > MAX_OTHER_TEXT_BYTES {
        first.text_cut = true;
    } else if !name.text.is_empty() {
        *held += name.text.len();
        first.other_texts.push(name.text);
    }
}

/// Every link of the tree, in document order.
pub(super) fn links(
    html: &Html,
    base: &Url,
    limits: &Limits,
    names: &Names,
    avoid: Option<&Avoid>,
) -> Links {
    let mut out = Links::default();
    let mut listed: HashSet<Url> = HashSet::new();
    let mut seen: HashMap<(Url, LinkSource), usize> = HashMap::new();
    // Bytes held in each link's `other_texts`, kept as a running count.
    let mut held_bytes: Vec<usize> = Vec::new();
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
                // A repeat of a destination is not dropped unread: its text
                // is judged with the first one's (`other_texts`), and the
                // destination is refused if any occurrence is refused.
                if let Some(&at) = seen.get(&(url.clone(), source)) {
                    // Once its text is cut the destination is refused whatever
                    // follows: no more work for its repeats.
                    if matches!(source, LinkSource::Anchor | LinkSource::Area)
                        && out.links.get(at).is_some_and(|l| !l.text_cut)
                        && let Some(er) = ElementRef::wrap(node)
                        && let Some(first) = out.links.get_mut(at)
                        && let Some(held) = held_bytes.get_mut(at)
                    {
                        repeat_text(first, held, names.of(html, er));
                    }
                    continue;
                }
                if out.links.len() == limits.max_links {
                    // New destinations are not kept past here, but each is
                    // still judged: only a refusal is kept.
                    out.truncated = true;
                    let judged = (html, names, avoid);
                    judge_past_cap(
                        &mut out,
                        &mut listed,
                        judged,
                        ElementRef::wrap(node),
                        url,
                        source,
                    );
                    continue;
                }
                seen.insert((url.clone(), source), out.links.len());
                let (text, full_text, text_cut, text_unresolved) =
                    if matches!(source, LinkSource::Anchor | LinkSource::Area)
                        && let Some(er) = ElementRef::wrap(node)
                    {
                        let text = display_text(
                            e,
                            node.descendants().skip(1).map(|n| n.value()),
                            e.name(),
                        );
                        let name = names.of(html, er);
                        let full = (name.text != text).then_some(name.text);
                        (text, full, name.cut, name.unresolved)
                    } else {
                        (String::new(), None, false, false)
                    };
                held_bytes.push(0);
                out.links.push(Link {
                    url,
                    source,
                    rel: rel_tokens(rel),
                    text,
                    full_text,
                    text_cut,
                    text_unresolved,
                    other_texts: Vec::new(),
                });
            }
        }
    }
    out
}
