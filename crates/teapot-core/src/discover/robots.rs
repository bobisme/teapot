//! `robots.txt`: Allow, Disallow and Sitemap lines as candidates.
//!
//! Disallow paths are candidates because they are where a site keeps what it
//! does not want indexed (admin areas, internal APIs). Whether the crawl
//! obeys them is the frontier's `[crawl] robots` option; this reader only
//! reports what the file says. A rule with a wildcard (`/a/*/b`, `/*.json$`)
//! is cut at the first `*` or `$`: `/a/` is requested, never the pattern.

use url::Url;

use super::{At, Discovery, DocKind, MAX_FOUND, MAX_ROBOTS_BYTES, Sink, Via, capped};

/// Longest line read (bytes); longer lines are skipped.
const MAX_LINE: usize = 2048;

/// Candidates from a `robots.txt` served at `base`.
///
/// Reads at most [`MAX_ROBOTS_BYTES`] and returns at most [`MAX_FOUND`] URLs.
/// Lines are ended by `\n` (a trailing `\r` is ignored); `#` starts a
/// comment; field names are case-insensitive.
#[must_use]
pub fn robots(base: &Url, text: &str) -> Discovery {
    let (text, cut) = capped(text, MAX_ROBOTS_BYTES);
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut sink = Sink::new(base, DocKind::Robots, MAX_FOUND);
    sink.out.truncated |= cut;
    let mut offset = 0usize;
    for line in text.split_inclusive('\n') {
        let at = offset;
        offset += line.len();
        if line.len() > MAX_LINE {
            continue;
        }
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((field, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        let field = field.trim();
        let (via, value) = if field.eq_ignore_ascii_case("sitemap") {
            (Via::RobotsSitemap, value)
        } else if field.eq_ignore_ascii_case("allow") {
            (Via::RobotsAllow, rule_prefix(value))
        } else if field.eq_ignore_ascii_case("disallow") {
            (Via::RobotsDisallow, rule_prefix(value))
        } else {
            continue;
        };
        if value.is_empty() || value == "/" {
            continue;
        }
        if !sink.push(value, via, At::Offset(at), false) {
            break;
        }
    }
    sink.finish()
}

/// The literal part of a rule: up to the first `*` or `$`. Empty when the
/// rule is not a path.
fn rule_prefix(value: &str) -> &str {
    let cut = value.find(['*', '$']).unwrap_or(value.len());
    let p = &value[..cut];
    if p.starts_with('/') { p } else { "" }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::assert_is_empty,
    clippy::format_collect,
    reason = "tests"
)]
mod tests {
    use super::*;

    fn base() -> Url {
        Url::parse("https://site.test/robots.txt").unwrap()
    }

    #[test]
    fn lines() {
        let txt = "\u{feff}User-agent: *\r\nDisallow: /admin/\r\nDISALLOW: /private/*/x # c\nAllow: /public/\nDisallow:\nDisallow: /\nDisallow: /*.json$\nDisallow: relative\nCrawl-delay: 5\nSitemap: https://site.test/sitemap.xml\nsitemap: /s2.xml\n#Disallow: /commented\n";
        let d = robots(&base(), txt);
        let got: Vec<_> = d.found.iter().map(|f| (f.url.as_str(), f.via)).collect();
        assert_eq!(
            got,
            vec![
                ("https://site.test/admin/", Via::RobotsDisallow),
                ("https://site.test/private/", Via::RobotsDisallow),
                ("https://site.test/public/", Via::RobotsAllow),
                ("https://site.test/sitemap.xml", Via::RobotsSitemap),
                ("https://site.test/s2.xml", Via::RobotsSitemap),
            ]
        );
        assert!(!d.truncated);
        assert!(d.found.iter().all(|f| f.doc == DocKind::Robots));
    }

    #[test]
    fn hostile() {
        let long = format!("Disallow: /{}\n", "a".repeat(100_000));
        assert!(robots(&base(), &long).found.is_empty());
        let many: String = (0..(MAX_FOUND + 5))
            .map(|i| format!("Disallow: /d{i}\n"))
            .collect();
        let d = robots(&base(), &many);
        assert_eq!(d.found.len(), MAX_FOUND);
        assert!(d.truncated);
        let big = "#".repeat(MAX_ROBOTS_BYTES) + "\nDisallow: /late\n";
        let d = robots(&base(), &big);
        assert!(d.truncated && d.found.is_empty());
    }
}
