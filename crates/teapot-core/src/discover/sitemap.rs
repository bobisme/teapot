//! `sitemap.xml` (urlset and sitemapindex) by a small tolerant tag scanner.
//!
//! This is deliberately not an XML parser, and no XML crate is used:
//!
//! * No DTD processing and no entity expansion. `<!DOCTYPE ...>` (with or
//!   without an internal subset) is skipped as text; only the five
//!   predefined entities and numeric character references are decoded inside
//!   a `<loc>`, each to a single character, so output is never longer than
//!   input. A user-defined entity (`&lol9;`) stays as the literal text
//!   `&lol9;`, so a billion-laughs document costs one linear pass. External
//!   entities are never resolved.
//! * Only `<loc>` elements are read: one inside `<sitemap>` is a
//!   [`Via::SitemapIndexEntry`] (fetch it and read it with
//!   [`sitemap_xml`] again), any other is a [`Via::SitemapUrl`]. Elements
//!   with the prefixes `image:`, `video:`, `news:`, `xhtml:` and `mobile:`
//!   (`<image:loc>`) are extensions and are skipped; other prefixes are
//!   ignored and the local name is used.
//! * Comments, processing instructions and CDATA outside a `<loc>` are
//!   skipped. Malformed markup is skipped a byte at a time, never an error.
//!
//! One pass, no recursion, no stack of open elements: nesting depth is not
//! tracked at all, so deep nesting costs nothing.

use memchr::{memchr, memmem};
use url::Url;

use super::{At, Discovery, DocKind, MAX_SITEMAP_BYTES, MAX_SITEMAP_FOUND, Sink, Via, capped};

/// Longest tag (`<` to `>`) recognised, in bytes.
const MAX_TAG: usize = 4096;
/// Longest `<loc>` text read, in bytes.
const MAX_LOC: usize = super::MAX_URL_LEN * 2;

/// Candidates from a sitemap or sitemap index served at `base`.
///
/// Reads at most [`MAX_SITEMAP_BYTES`] and returns at most
/// [`MAX_SITEMAP_FOUND`] URLs. A sitemap index may name itself or its
/// parents: discovery keeps no state, the frontier de-duplicates and stops at
/// [`MAX_SITEMAP_INDEX_DEPTH`](super::MAX_SITEMAP_INDEX_DEPTH).
#[must_use]
pub fn sitemap_xml(base: &Url, text: &str) -> Discovery {
    let (text, cut) = capped(text, MAX_SITEMAP_BYTES);
    let b = text.as_bytes();
    let n = b.len();
    let mut sink = Sink::new(base, DocKind::Sitemap, MAX_SITEMAP_FOUND);
    sink.out.truncated |= cut;
    let mut in_sitemap = false;
    let mut i = 0usize;
    let mut gt = 0usize;
    while let Some(p) = memchr(b'<', &b[i..]) {
        i += p;
        let rest = &b[i..];
        if rest.starts_with(b"<!--") {
            i = memmem::find(&rest[4..], b"-->").map_or(n, |q| i + 4 + q + 3);
        } else if rest.starts_with(b"<![CDATA[") {
            i = memmem::find(&rest[9..], b"]]>").map_or(n, |q| i + 9 + q + 3);
        } else if rest.starts_with(b"<!") {
            i = skip_declaration(b, i);
        } else if rest.starts_with(b"<?") {
            i = memmem::find(&rest[2..], b"?>").map_or(n, |q| i + 2 + q + 2);
        } else {
            // The next `>` is looked up once per `>`, not once per `<`, so a
            // run of `<` with no `>` costs one pass.
            if gt <= i {
                match memchr(b'>', &b[i..]) {
                    Some(q) => gt = i + q,
                    None => break,
                }
            }
            let end = gt - i;
            if end > MAX_TAG {
                i += 1;
                continue;
            }
            let tag = &rest[1..end];
            let closing = tag.first() == Some(&b'/');
            let self_closing = tag.last() == Some(&b'/');
            let name = tag_name(if closing { &tag[1..] } else { tag });
            let after = i + end + 1;
            i = after;
            match (name, closing) {
                (b"sitemap", false) => in_sitemap = !self_closing,
                (b"sitemap", true) | (b"url", false) => in_sitemap = false,
                (b"loc", false) if !self_closing => {
                    let (value, next) = loc_text(text, after);
                    i = next;
                    let via = if in_sitemap {
                        Via::SitemapIndexEntry
                    } else {
                        Via::SitemapUrl
                    };
                    if !value.is_empty() && !sink.push(&value, via, At::Offset(after), false) {
                        break;
                    }
                }
                _ => {}
            }
        }
        if i >= n {
            break;
        }
    }
    sink.finish()
}

/// Local element name, lowercased by comparison; `b""` for names that must
/// be ignored (extension prefixes, odd characters).
fn tag_name(tag: &[u8]) -> &[u8] {
    let end = tag
        .iter()
        .position(|c| c.is_ascii_whitespace() || *c == b'/')
        .unwrap_or(tag.len());
    let full = &tag[..end];
    let name = match full.iter().position(|c| *c == b':') {
        None => full,
        Some(p) => {
            let prefix = &full[..p];
            if [&b"image"[..], b"video", b"news", b"xhtml", b"mobile"]
                .iter()
                .any(|x| x.eq_ignore_ascii_case(prefix))
            {
                return b"";
            }
            &full[p + 1..]
        }
    };
    for known in [&b"sitemap"[..], b"url", b"loc"] {
        if known.eq_ignore_ascii_case(name) {
            return known;
        }
    }
    b""
}

/// `<!DOCTYPE ... [ ... ]>` and other declarations: skipped to the `>` that
/// closes them, brackets and quotes respected. Returns the index after it,
/// or the end of input.
const fn skip_declaration(b: &[u8], start: usize) -> usize {
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut j = start + 2;
    while j < b.len() {
        let c = b[j];
        match (quote, c) {
            (Some(q), _) => {
                if c == q {
                    quote = None;
                }
            }
            (None, b'"' | b'\'') => quote = Some(c),
            (None, b'[') => depth += 1,
            (None, b']') => depth = depth.saturating_sub(1),
            (None, b'>') if depth == 0 => return j + 1,
            _ => {}
        }
        j += 1;
    }
    b.len()
}

/// The text of a `<loc>` that starts at `from`: up to the next `<`, or the
/// content of a CDATA section; entities decoded. Returns the value (empty if
/// too long) and where scanning resumes.
fn loc_text(text: &str, from: usize) -> (String, usize) {
    let b = text.as_bytes();
    let mut j = from;
    while j < b.len() && b[j].is_ascii_whitespace() {
        j += 1;
    }
    if b[j.min(b.len())..].starts_with(b"<![CDATA[") {
        let s = j + 9;
        let e = memmem::find(&b[s..], b"]]>").map_or(b.len(), |q| s + q);
        let raw = &text[s..e];
        let next = (e + 3).min(b.len());
        return (
            if raw.len() > MAX_LOC {
                String::new()
            } else {
                raw.trim().to_owned()
            },
            next,
        );
    }
    let e = memchr(b'<', &b[from..]).map_or(b.len(), |q| from + q);
    let raw = &text[from..e];
    if raw.len() > MAX_LOC {
        return (String::new(), e);
    }
    (decode_entities(raw.trim()), e)
}

/// The five predefined entities and `&#N;` / `&#xN;`; anything else is left
/// as written. Never longer than the input.
fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find('&') {
        out.push_str(&rest[..p]);
        rest = &rest[p..];
        let decoded = rest.find(';').filter(|e| *e <= 10).and_then(|e| {
            let name = &rest[1..e];
            let c = match name {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => name.strip_prefix('#').and_then(|num| {
                    let code = match num.strip_prefix(['x', 'X']) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                        None => num.parse().ok()?,
                    };
                    char::from_u32(code)
                }),
            };
            c.map(|c| (c, e))
        });
        if let Some((c, e)) = decoded {
            out.push(c);
            rest = &rest[e + 1..];
        } else {
            out.push('&');
            rest = &rest[1..];
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::format_push_string,
    clippy::format_collect,
    reason = "tests"
)]
mod tests {
    use super::*;

    fn base() -> Url {
        Url::parse("https://site.test/sitemap.xml").unwrap()
    }

    fn pairs(d: &Discovery) -> Vec<(&str, Via)> {
        d.found.iter().map(|f| (f.url.as_str(), f.via)).collect()
    }

    #[test]
    fn urlset() {
        let xml = r#"<?xml version="1.0"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">
  <!-- <loc>https://site.test/commented</loc> -->
  <url><loc>https://site.test/a?x=1&amp;y=2</loc><lastmod>2026-01-01</lastmod>
    <image:image><image:loc>https://site.test/img.png</image:loc></image:image></url>
  <url><loc><![CDATA[https://site.test/b?q=1&r=2]]></loc></url>
  <url><LOC> /relative </LOC></url>
  <url><loc/></url>
</urlset>"#;
        let d = sitemap_xml(&base(), xml);
        assert_eq!(
            pairs(&d),
            vec![
                ("https://site.test/a?x=1&y=2", Via::SitemapUrl),
                ("https://site.test/b?q=1&r=2", Via::SitemapUrl),
                ("https://site.test/relative", Via::SitemapUrl),
            ]
        );
    }

    #[test]
    fn index_including_itself() {
        let xml = "<sitemapindex><sitemap><loc>https://site.test/sitemap.xml</loc></sitemap><sitemap><loc>https://site.test/p1.xml</loc></sitemap></sitemapindex>";
        let d = sitemap_xml(&base(), xml);
        assert_eq!(
            pairs(&d),
            vec![
                ("https://site.test/sitemap.xml", Via::SitemapIndexEntry),
                ("https://site.test/p1.xml", Via::SitemapIndexEntry),
            ]
        );
    }

    #[test]
    fn billion_laughs_is_inert() {
        let mut dtd =
            String::from("<?xml version=\"1.0\"?>\n<!DOCTYPE lolz [\n <!ENTITY lol \"lol\">\n");
        for i in 1..10 {
            let prev = if i == 1 {
                "lol".to_owned()
            } else {
                format!("lol{}", i - 1)
            };
            dtd.push_str(&format!(
                " <!ENTITY lol{i} \"{}\">\n",
                format!("&{prev};").repeat(10)
            ));
        }
        dtd.push_str("]>\n<urlset><url><loc>https://site.test/&lol9;</loc></url><url><loc>https://site.test/ok</loc></url></urlset>");
        let d = sitemap_xml(&base(), &dtd);
        // The entity is not expanded: the output is tiny and holds the text as written.
        assert!(d.found.iter().all(|f| f.url.len() < 100), "{:?}", d.found);
        assert!(d.found.iter().any(|f| f.url == "https://site.test/ok"));
        // External entity: never read, never in output.
        let xxe = "<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><urlset><url><loc>https://site.test/&e;</loc></url></urlset>";
        let d = sitemap_xml(&base(), xxe);
        assert!(d.found.iter().all(|f| !f.url.contains("root:")));
    }

    #[test]
    fn hostile_markup() {
        for s in [
            "<",
            "<loc",
            "<loc>",
            "<loc><![CDATA[",
            "<!--",
            "<!DOCTYPE [",
            "<?",
            "<<<<>>>>",
            "<loc>&",
            "<loc>&#99999999999;</loc>",
        ] {
            let _ = sitemap_xml(&base(), s);
        }
        let deep = "<a>".repeat(1_000_000) + "<loc>https://site.test/deep</loc>";
        assert_eq!(sitemap_xml(&base(), &deep).found.len(), 1);
        let unclosed = "<loc ".repeat(100_000);
        let _ = sitemap_xml(&base(), &unclosed);
    }

    #[test]
    fn url_cap() {
        let xml: String = (0..(MAX_SITEMAP_FOUND + 10))
            .map(|i| format!("<url><loc>https://site.test/p{i}</loc></url>"))
            .collect();
        let d = sitemap_xml(&base(), &xml);
        assert_eq!(d.found.len(), MAX_SITEMAP_FOUND);
        assert!(d.truncated);
    }

    #[test]
    fn entities() {
        assert_eq!(
            decode_entities("a&amp;b&lt;&#65;&#x42;&bogus;&"),
            "a&b<AB&bogus;&"
        );
    }
}
