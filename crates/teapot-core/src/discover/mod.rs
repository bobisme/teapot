//! URL discovery without a browser.
//!
//! Plan 9.1: `from_script(text)` (path and
//! URL literals, template-literal prefixes, `fetch(`/`axios.` arguments,
//! router `path:` entries), `from_json(value)`, `from_source_map(json)`,
//! `robots(text)` (Allow, Disallow and Sitemap lines; Disallow paths are
//! candidates, obeying is the frontier's `[crawl] robots` option) and
//! `sitemap_xml(text)`. Size caps on every input. Fuzz target:
//! `fuzz/fuzz_targets/discover.rs`.
//!
//! Owner: bn-1fvj (M4, notes/m4-layout.md).
//!
//! # Contract
//!
//! Discovery only reads bytes it is given; it never fetches. Every input is
//! hostile (a script, a JSON body, a source map, `robots.txt` or
//! `sitemap.xml` served by the target), so every function is total: it never
//! panics, and every limit is a constant in this file.
//!
//! * Each function takes the URL of the document (`base`) and returns
//!   absolute `http`/`https` URLs, joined with the `url` crate exactly as the
//!   HTML link extractor does ([`join_http`]: fragment dropped, other
//!   schemes dropped, 2048 byte limit).
//! * Each [`Found`] says where it came from: the kind of document
//!   ([`DocKind`]), how the text looked ([`Via`]) and where ([`At`], a byte
//!   offset into the text or a JSON key path), so the crawler can show why it
//!   requested a URL.
//! * Scope, robots rules, depth and de-duplication across documents belong to
//!   the frontier. A sitemap index that names itself is returned as an
//!   ordinary [`Via::SitemapIndexEntry`] candidate: the frontier dedups the
//!   URL, and bounds nesting with [`MAX_SITEMAP_INDEX_DEPTH`] (discovery
//!   keeps no state between documents).
//!
//! # Caps
//!
//! | Cap | Value | Effect |
//! |---|---|---|
//! | [`MAX_TEXT_BYTES`] | 8 MiB | scripts and JSON: input is cut at a character boundary, `truncated` is set |
//! | [`MAX_MAP_BYTES`] | 16 MiB | source maps (whole JSON text); `sourcesContent` shares one [`MAX_TEXT_BYTES`] budget |
//! | [`MAX_ROBOTS_BYTES`] | 1 MiB | `robots.txt` |
//! | [`MAX_SITEMAP_BYTES`] | 16 MiB | `sitemap.xml` |
//! | [`MAX_FOUND`] | 5,000 | URLs returned per document |
//! | [`MAX_SITEMAP_FOUND`] | 50,000 | URLs per sitemap (the protocol's own limit) |
//! | [`MAX_JSON_DEPTH`] | 64 | nesting walked in JSON (the walk is iterative, so a deeper value cannot overflow the stack) |
//! | [`MAX_JSON_NODES`] | 2,000,000 | JSON values visited |
//!
//! Hitting any of them sets [`Discovery::truncated`].
//!
//! # Matching and why it cannot backtrack
//!
//! No regular expression is used. The script reader is a single left-to-right
//! pass over the bytes (a small lexer for quoted strings, template literals,
//! comments and regular-expression literals); the other readers are line or
//! tag scanners. Each byte is looked at a constant number of times: a quoted
//! string that is not closed before a newline is skipped to that newline, a
//! regex literal guess that fails costs at most 4 KiB and all failed guesses
//! together are charged to one budget of `16 * input length`, after which the
//! guess is off. Classifying a literal is a scan over at most
//! [`MAX_LITERAL`] bytes. So the work is O(n) with no input that makes it
//! worse.

mod classify;
mod join;
mod json;
mod robots;
mod script;
mod sitemap;

use std::collections::HashSet;

use serde::Serialize;
/// The URL type of every function here (re-exported so the fuzz crate and
/// callers need not name the `url` crate).
pub use url::Url;

pub use join::{JoinSkip, MAX_URL_LEN, join_http, join_http_raw};
pub use json::{from_json, from_json_str, from_source_map};
pub use robots::robots;
pub use script::from_script;
pub use sitemap::sitemap_xml;

/// Largest script or JSON text read (bytes); more is ignored.
pub const MAX_TEXT_BYTES: usize = 8 * 1024 * 1024;
/// Largest source map read (bytes).
pub const MAX_MAP_BYTES: usize = 16 * 1024 * 1024;
/// Largest `robots.txt` read (bytes).
pub const MAX_ROBOTS_BYTES: usize = 1024 * 1024;
/// Largest `sitemap.xml` read (bytes).
pub const MAX_SITEMAP_BYTES: usize = 16 * 1024 * 1024;
/// URLs returned per script, JSON document, source map or `robots.txt`.
pub const MAX_FOUND: usize = 5_000;
/// URLs returned per sitemap (the sitemap protocol allows 50,000).
pub const MAX_SITEMAP_FOUND: usize = 50_000;
/// JSON nesting walked; deeper values are skipped.
pub const MAX_JSON_DEPTH: usize = 64;
/// JSON values visited in one document.
pub const MAX_JSON_NODES: usize = 2_000_000;
/// Longest string literal that can be a candidate (bytes).
pub const MAX_LITERAL: usize = 2048;
/// How deep the frontier should follow sitemap indexes (an index naming
/// itself, or a chain, stops here). Discovery itself keeps no state.
pub const MAX_SITEMAP_INDEX_DEPTH: usize = 3;

/// What kind of document a candidate was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DocKind {
    /// A JavaScript text.
    Script,
    /// A JSON body.
    Json,
    /// A source map.
    SourceMap,
    /// `robots.txt`.
    Robots,
    /// `sitemap.xml` (urlset or sitemapindex).
    Sitemap,
}

/// How the candidate looked in its document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Via {
    /// A string literal that is a URL or a rooted path.
    Literal,
    /// The static start of a template literal (`/api/users/${id}`).
    TemplatePrefix,
    /// The first argument of `fetch(`, `axios.get(`, `$.ajax(` and similar,
    /// or the URL argument of `.open("GET", ...)`.
    CallArg,
    /// A router `path:` entry (a route, possibly with `:param` segments).
    RoutePath,
    /// A string leaf of a JSON document.
    JsonLeaf,
    /// A name in a source map's `sources` list.
    SourceMapSource,
    /// An `Allow:` line.
    RobotsAllow,
    /// A `Disallow:` line (a candidate, not an obeyed rule).
    RobotsDisallow,
    /// A `Sitemap:` line.
    RobotsSitemap,
    /// A page `<loc>` in a sitemap `<urlset>`.
    SitemapUrl,
    /// A `<loc>` of a `<sitemap>` in a sitemap index: fetch it and read it
    /// with [`sitemap_xml`].
    SitemapIndexEntry,
}

/// Where in the document a candidate was found.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum At {
    /// A byte offset into the text (the line start for `robots.txt`).
    Offset(usize),
    /// A JSON key path such as `$.links[2].href` or, in a source map,
    /// `sourcesContent[3]@1042` (content index, byte offset).
    Key(String),
}

/// One discovered URL and why it was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Found {
    /// Absolute `http`/`https` URL, fragment removed.
    pub url: String,
    /// Kind of document.
    pub doc: DocKind,
    /// How it looked.
    pub via: Via,
    /// Where it was.
    pub at: At,
    /// The text had a `:param`, `{param}` or `[param]` segment (a route
    /// pattern); the URL holds the pattern text as written, so the frontier
    /// should not request it as is.
    pub templated: bool,
}

/// What one document gave.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Discovery {
    /// Candidates in document order, each URL once (first sighting wins).
    pub found: Vec<Found>,
    /// A cap was hit (input cut, too many URLs, JSON too deep or large): the
    /// list is not complete.
    pub truncated: bool,
}

/// Why a JSON text could not be read.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DiscoverError {
    /// The text is not JSON (or nests deeper than the parser allows).
    #[error("not valid JSON: {0}")]
    Json(String),
    /// A source map that is JSON but not an object.
    #[error("a source map must be a JSON object")]
    NotAMap,
}

/// Collects candidates for one document: joins, de-duplicates and enforces
/// the per-document URL cap.
pub(crate) struct Sink<'a> {
    base: &'a Url,
    doc: DocKind,
    cap: usize,
    seen: HashSet<String>,
    pub(crate) out: Discovery,
}

impl<'a> Sink<'a> {
    pub(crate) fn new(base: &'a Url, doc: DocKind, cap: usize) -> Self {
        Self {
            base,
            doc,
            cap,
            seen: HashSet::new(),
            out: Discovery::default(),
        }
    }

    /// True when no more candidates are accepted.
    pub(crate) const fn full(&self) -> bool {
        self.out.found.len() >= self.cap
    }

    /// Join `raw` against the document URL and record it. Returns false when
    /// the cap is reached (callers stop reading).
    pub(crate) fn push(&mut self, raw: &str, via: Via, at: At, templated: bool) -> bool {
        if self.full() {
            self.out.truncated = true;
            return false;
        }
        let Some(url) = join_http(self.base, raw) else {
            return true;
        };
        if self.seen.insert(url.as_str().to_owned()) {
            self.out.found.push(Found {
                url: url.into(),
                doc: self.doc,
                via,
                at,
                templated,
            });
        }
        true
    }

    pub(crate) fn finish(self) -> Discovery {
        self.out
    }
}

/// `text` cut to `cap` bytes at a character boundary; the flag says whether
/// anything was cut.
pub(crate) fn capped(text: &str, cap: usize) -> (&str, bool) {
    if text.len() <= cap {
        (text, false)
    } else {
        (&text[..text.floor_char_boundary(cap)], true)
    }
}
