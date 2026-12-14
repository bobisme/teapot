//! The crawl frontier (plan 9.1), shared by HTTP and browser mode.
//!
//! It decides WHAT to request next. It never sends, never sleeps and reads
//! no clock; when to send is the job loop's (`admit()`, engine/jobs,
//! bn-1woy, which also owns the per-host rate).
//!
//! # Contract
//!
//! * **Pure and deterministic.** [`Frontier`] is plain data: the same calls
//!   in the same order give the same items in the same order, the same skip
//!   counts and the same examples. The queue is first in, first out (a
//!   breadth-first crawl); nothing returned depends on hash-map order.
//! * **Scope first.** The caller gives the scope as an [`InScope`] (a
//!   closure is one): a URL out of scope is never queued, whatever found it,
//!   a redirect target included ([`Frontier::redirected`]).
//! * **Everything is bounded** ([`bounds`], [`Options`]): the queue, the
//!   URLs remembered for deduplication, the samples per shape, the children
//!   per parent, the depth, the pages handed out, the bytes of one URL and
//!   the bytes kept in all. A candidate that hits a bound is not queued: it
//!   is counted under a [`Reason`] and the first [`Options::max_examples`]
//!   of each reason are kept as examples. Counts are exact; the example
//!   lists are bounded.
//! * **Why.** Every [`Item`] and example keeps where it was found and how
//!   ([`Why`]: the page, the link element, form, script literal, sitemap,
//!   robots line, redirect, seed or history flow), so `crawl status` and the
//!   flow can say why a URL was requested.
//!
//! # What is skipped, in the order it is checked
//!
//! | Reason | When |
//! |---|---|
//! | `not-http` | not an `http`/`https` URL with a host, or it does not parse |
//! | `too-long` | longer than [`Options::max_url_bytes`] |
//! | `out-of-scope` | the caller's [`InScope`] says no |
//! | `templated` | a discovered route pattern (`/users/:id`): never requested as written; kept in [`Summary::routes`] |
//! | `robots-disallowed` | a `Disallow:` candidate while [`RobotsMode::List`] (the default; `--robots follow` fetches them) |
//! | `sitemap-depth` | a sitemap index nested deeper than [`crate::discover::MAX_SITEMAP_INDEX_DEPTH`] |
//! | `asset` | a stylesheet, icon, image, font or media file: nothing to crawl |
//! | `destructive` | the avoid list ([`Avoid`]) matches the URL's path or query, the link text or label, or the form's action, name or submit value; or a state rule does (`?action=disable`, `?phpids=on`, `?debug=on`, a `GET` form with a password field: rule `password-form`) |
//! | `post-form` | a `POST` form while [`FormsMode::Get`] (the default; `--forms all` queues it, marked state-changing) |
//! | `depth` | deeper than [`Options::max_depth`] |
//! | `duplicate` | this exact request was queued before |
//! | `page-limit` | [`Options::max_pages`] requests were queued already |
//! | `shape-seen` | [`Options::per_shape`] samples of its endpoint shape (`crate::shape`) were queued |
//! | `sibling-cap` | its parent path has [`Options::siblings`] children queued already, or [`Options::root_siblings`] for children of the root path `/` (the shape key is decided from one URL, so `/users/alice` and `/users/bob` are two shapes; this caps a listing of 10,000 slugs, while a site's many top-level sections stay under the larger root cap) |
//! | `memory-full` | [`Options::max_seen`] requests or [`Options::max_kept_bytes`] bytes are remembered |
//! | `queue-full` | [`Options::max_queue`] items wait already |
//!
//! A skipped candidate leaves no trace in the deduplication state, so a URL
//! skipped for `queue-full` may be queued when found again later.
//!
//! # Forms
//!
//! A `GET` form is queued as the URL of its typed dummy submission
//! ([`crate::html::Form::dummy_plan`], [`crate::html::Form::get_url`]). A
//! `POST` form is skipped with `post-form` unless [`FormsMode::All`]; then
//! it is queued with [`Item::method`] `POST` and [`Item::form`] holding the
//! encoding and the planned fields, and [`Item::state_changing`] is true:
//! the caller builds the body from them. A planned field may hold a hidden
//! token or a page-filled password: [`Item::shown_url`], the `Debug` output
//! and every example mask them, so the result and the logs never hold one.
//!
//! # API operations (bn-35go)
//!
//! [`Frontier::push_api`] takes a request the caller built from an
//! imported API operation ([`ApiEntry`]: any [`Method`], the URL, a body).
//! It is checked by the same rules in the same order as a link, except the
//! per-shape and sibling caps, and kept with [`Source::Api`]. A method other
//! than `GET`, `HEAD` and `OPTIONS` makes [`Item::state_changing`] true.
//!
//! # Destructive words
//!
//! The one list and matcher is [`Avoid`] (`crawl/avoid.rs`): words and
//! phrases, not substrings, case-blind, across `-`, `_`, spaces and
//! camelCase, over a URL's path, query and fragment. [`DEFAULT_AVOID`] is
//! the union of this bone's list and browser exploration's (bn-1gy3), which
//! calls [`Avoid::match_text`] on element labels and [`Avoid::match_url`] on
//! hrefs. `[crawl] avoid` adds words ([`Avoid::with_defaults`]).
//!
//! Owner: bn-3n26. `shell.rs` (the JavaScript-shell guess that picks the
//! crawl mode) is bn-3572's. M4, notes/m4-layout.md.

mod avoid;
mod frontier;
pub mod shell;
#[cfg(test)]
mod tests;

use std::fmt;

use serde::{Deserialize, Serialize, Serializer};
use url::Url;

pub use avoid::{
    Avoid, AvoidError, DEFAULT_AVOID, MAX_AVOID_WORD_BYTES, MAX_AVOID_WORDS, MAX_TEXT_BYTES,
    MAX_WORDS, SETTING_NAMES, STATE_VERBS,
};
pub use frontier::{Frontier, InScope};

use crate::discover::DocKind;
use crate::html::{Enctype, FieldKind, LinkSource, PlannedField};
use crate::redact::{RecordedText, RecordedUrl};
use crate::shape::ShapeKey;

/// The numeric crawl options: default, least and largest value. The crawl
/// options (`[crawl]` in config.toml, `crawl start` flags) may set any value
/// in `min..=max`; the largest is a hard ceiling.
pub mod bounds {
    /// One numeric option.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Bound {
        /// The option's key in `[crawl]` (kebab-case).
        pub key: &'static str,
        /// Its default.
        pub default: u64,
        /// The least value allowed.
        pub min: u64,
        /// The hard ceiling.
        pub max: u64,
    }

    /// Links followed from a seed (a seed is depth 0).
    pub const MAX_DEPTH: Bound = Bound {
        key: "max-depth",
        default: 5,
        min: 0,
        max: 64,
    };
    /// Requests queued in all (so handed out) by one crawl.
    pub const MAX_PAGES: Bound = Bound {
        key: "max-pages",
        default: 10_000,
        min: 1,
        max: 1_000_000,
    };
    /// Items waiting at once.
    pub const MAX_QUEUE: Bound = Bound {
        key: "max-queue",
        default: 10_000,
        min: 1,
        max: 1_000_000,
    };
    /// Requests remembered for deduplication.
    pub const MAX_SEEN: Bound = Bound {
        key: "max-seen",
        default: 100_000,
        min: 1,
        max: 2_000_000,
    };
    /// Samples requested of one endpoint shape.
    pub const PER_SHAPE: Bound = Bound {
        key: "per-shape",
        default: 3,
        min: 1,
        max: 1_000,
    };
    /// Children requested under one parent path.
    pub const SIBLINGS: Bound = Bound {
        key: "siblings",
        default: 20,
        min: 1,
        max: 100_000,
    };
    /// Children requested under the root path `/` (a site's top-level
    /// sections: about, pricing, docs, blog, ...).
    pub const ROOT_SIBLINGS: Bound = Bound {
        key: "root-siblings",
        default: 200,
        min: 1,
        max: 100_000,
    };
    /// Bytes of one URL.
    pub const MAX_URL_BYTES: Bound = Bound {
        key: "max-url-bytes",
        default: 4096,
        min: 256,
        max: 16 * 1024,
    };
    /// Bytes of URLs, reasons and form fields kept in all.
    pub const MAX_KEPT_BYTES: Bound = Bound {
        key: "max-kept-bytes",
        default: 64 * 1024 * 1024,
        min: 64 * 1024,
        max: 1024 * 1024 * 1024,
    };
    /// Examples kept per skip reason.
    pub const MAX_EXAMPLES: Bound = Bound {
        key: "max-examples",
        default: 20,
        min: 0,
        max: 1_000,
    };
    /// Every numeric option, in [`super::Options`] field order.
    pub const ALL: &[Bound] = &[
        MAX_DEPTH,
        MAX_PAGES,
        MAX_QUEUE,
        MAX_SEEN,
        PER_SHAPE,
        SIBLINGS,
        ROOT_SIBLINGS,
        MAX_URL_BYTES,
        MAX_KEPT_BYTES,
        MAX_EXAMPLES,
    ];
}

/// Known routes (templated discoveries) kept for the site map; more are
/// counted in [`Summary::routes_dropped`].
pub const MAX_ROUTES: usize = 1_000;
/// Bytes of a link text or label kept in a [`Why`].
pub const MAX_LABEL_BYTES: usize = 256;
/// Bytes of a JSON key path ([`At::Key`]) kept in a [`Why`].
pub const MAX_AT_BYTES: usize = 256;

/// Which forms the crawl submits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FormsMode {
    /// `GET` forms only (the default): a `POST` form is an action.
    #[default]
    Get,
    /// `GET` and `POST` forms (`--forms all`); a `POST` is state-changing.
    All,
}

impl FormsMode {
    /// The word in config and output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::All => "all",
        }
    }
}

/// What the crawl does with `robots.txt` `Disallow:` paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RobotsMode {
    /// Listed in the result as found and not fetched (`robots-disallowed`),
    /// the default.
    #[default]
    List,
    /// Fetched like any other candidate (`--robots follow`).
    Follow,
}

impl RobotsMode {
    /// The word in config and output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Follow => "follow",
        }
    }
}

/// The crawl options the frontier applies. Build with `Options::default()`
/// and change fields; [`Frontier::new`] checks them against [`bounds`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// [`bounds::MAX_DEPTH`].
    pub max_depth: u64,
    /// [`bounds::MAX_PAGES`].
    pub max_pages: u64,
    /// [`bounds::MAX_QUEUE`].
    pub max_queue: u64,
    /// [`bounds::MAX_SEEN`].
    pub max_seen: u64,
    /// [`bounds::PER_SHAPE`].
    pub per_shape: u64,
    /// [`bounds::SIBLINGS`].
    pub siblings: u64,
    /// [`bounds::ROOT_SIBLINGS`]: the cap for children of `/`, where
    /// [`Options::siblings`] applies everywhere else.
    pub root_siblings: u64,
    /// [`bounds::MAX_URL_BYTES`].
    pub max_url_bytes: u64,
    /// [`bounds::MAX_KEPT_BYTES`].
    pub max_kept_bytes: u64,
    /// [`bounds::MAX_EXAMPLES`].
    pub max_examples: u64,
    /// Which forms are submitted.
    pub forms: FormsMode,
    /// What `Disallow:` candidates get.
    pub robots: RobotsMode,
    /// The destructive-word list ([`Avoid::none`] turns avoidance off).
    pub avoid: Avoid,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            max_depth: bounds::MAX_DEPTH.default,
            max_pages: bounds::MAX_PAGES.default,
            max_queue: bounds::MAX_QUEUE.default,
            max_seen: bounds::MAX_SEEN.default,
            per_shape: bounds::PER_SHAPE.default,
            siblings: bounds::SIBLINGS.default,
            root_siblings: bounds::ROOT_SIBLINGS.default,
            max_url_bytes: bounds::MAX_URL_BYTES.default,
            max_kept_bytes: bounds::MAX_KEPT_BYTES.default,
            max_examples: bounds::MAX_EXAMPLES.default,
            forms: FormsMode::default(),
            robots: RobotsMode::default(),
            avoid: Avoid::default(),
        }
    }
}

/// A crawl option outside its bound.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("crawl option {key} is {value}; it must be {min} to {max}")]
pub struct OptionsError {
    /// The option's key.
    pub key: &'static str,
    /// The value given.
    pub value: u64,
    /// The least allowed.
    pub min: u64,
    /// The ceiling.
    pub max: u64,
}

impl Options {
    /// The numeric options in [`bounds::ALL`] order.
    #[must_use]
    pub const fn numbers(&self) -> [u64; 10] {
        [
            self.max_depth,
            self.max_pages,
            self.max_queue,
            self.max_seen,
            self.per_shape,
            self.siblings,
            self.root_siblings,
            self.max_url_bytes,
            self.max_kept_bytes,
            self.max_examples,
        ]
    }

    /// Every numeric option within its bound.
    ///
    /// # Errors
    ///
    /// [`OptionsError`] naming the first option out of bounds.
    pub fn check(&self) -> Result<(), OptionsError> {
        for (bound, value) in bounds::ALL.iter().zip(self.numbers()) {
            if !(bound.min..=bound.max).contains(&value) {
                return Err(OptionsError {
                    key: bound.key,
                    value,
                    min: bound.min,
                    max: bound.max,
                });
            }
        }
        Ok(())
    }
}

/// Why a candidate was not queued: one stable word each (module docs, in
/// the order they are checked), used by `crawl status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    /// Not an `http`/`https` URL with a host.
    NotHttp,
    /// Longer than [`Options::max_url_bytes`].
    TooLong,
    /// Out of the caller's scope.
    OutOfScope,
    /// A route pattern, not a URL.
    Templated,
    /// A robots `Disallow:` path, not followed.
    RobotsDisallowed,
    /// A sitemap index nested too deep.
    SitemapDepth,
    /// A stylesheet, image, font or media file.
    Asset,
    /// The avoid list matched.
    Destructive,
    /// A `POST` form while only `GET` forms are submitted.
    PostForm,
    /// Deeper than [`Options::max_depth`].
    Depth,
    /// Queued before.
    Duplicate,
    /// [`Options::max_pages`] reached.
    PageLimit,
    /// [`Options::per_shape`] samples of the shape queued.
    ShapeSeen,
    /// [`Options::siblings`] children of the parent path queued.
    SiblingCap,
    /// [`Options::max_seen`] or [`Options::max_kept_bytes`] reached.
    MemoryFull,
    /// [`Options::max_queue`] items waiting.
    QueueFull,
}

impl Reason {
    /// Every reason, in check order.
    pub const ALL: [Self; 16] = [
        Self::NotHttp,
        Self::TooLong,
        Self::OutOfScope,
        Self::Templated,
        Self::RobotsDisallowed,
        Self::SitemapDepth,
        Self::Asset,
        Self::Destructive,
        Self::PostForm,
        Self::Depth,
        Self::Duplicate,
        Self::PageLimit,
        Self::ShapeSeen,
        Self::SiblingCap,
        Self::MemoryFull,
        Self::QueueFull,
    ];

    /// The stable word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotHttp => "not-http",
            Self::TooLong => "too-long",
            Self::OutOfScope => "out-of-scope",
            Self::Templated => "templated",
            Self::RobotsDisallowed => "robots-disallowed",
            Self::SitemapDepth => "sitemap-depth",
            Self::Asset => "asset",
            Self::Destructive => "destructive",
            Self::PostForm => "post-form",
            Self::Depth => "depth",
            Self::Duplicate => "duplicate",
            Self::PageLimit => "page-limit",
            Self::ShapeSeen => "shape-seen",
            Self::SiblingCap => "sibling-cap",
            Self::MemoryFull => "memory-full",
            Self::QueueFull => "queue-full",
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How a candidate was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Source {
    /// A URL the operator gave.
    Seed,
    /// A flow of the proxy history (a flow filter picked it).
    History {
        /// The flow's id.
        flow: u64,
    },
    /// `robots.txt` or `sitemap.xml` of a seed's origin, asked for by the
    /// crawl itself.
    SiteFile,
    /// An HTML link.
    Link {
        /// The element (`a`, `area`, `link`, `frame`, `script`,
        /// `meta-refresh`, `form`).
        #[serde(serialize_with = "link_source")]
        element: LinkSource,
    },
    /// An HTML form's dummy submission.
    Form {
        /// `get` or `post`.
        method: Method,
    },
    /// URL discovery (`crate::discover`): a script, JSON, source map,
    /// `robots.txt` or sitemap.
    Found {
        /// The kind of document.
        doc: DocKind,
        /// How it looked.
        via: crate::discover::Via,
        /// Where it was (a JSON key path recorded, then cut to
        /// [`MAX_AT_BYTES`]).
        at: FoundAt,
    },
    /// A link or route found in the rendered page (browser mode).
    Rendered,
    /// The server redirected to it.
    Redirect,
    /// An operation of an imported API description (`crawl start
    /// --from-api`, bn-35go).
    Api {
        /// The method and the path as the description spells it (`GET
        /// /teas/{id}`): target text, recorded whole, then cut to
        /// [`MAX_LABEL_BYTES`].
        operation: RecordedText,
        /// The stored document the request was built from.
        document: i64,
    },
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's serialize_with passes a reference"
)]
fn link_source<S: Serializer>(source: &LinkSource, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(source.as_str())
}

/// Where in its document a discovered candidate was, as kept
/// ([`crate::discover::At`] with its key path recorded: bn-2sga, a page
/// writes the keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FoundAt {
    /// A byte offset into the text.
    Offset(usize),
    /// A JSON key path, recorded whole, then cut to [`MAX_AT_BYTES`].
    Key(RecordedText),
}

impl FoundAt {
    /// The kept form of `at`.
    #[must_use]
    pub fn of(at: &crate::discover::At) -> Self {
        match at {
            crate::discover::At::Offset(o) => Self::Offset(*o),
            crate::discover::At::Key(k) => Self::Key(RecordedText::record_cut(k, MAX_AT_BYTES)),
        }
    }
}

/// Why an entry is there: how it was found, on which page, under which
/// text. Bounded: the page is an item's URL (at most
/// [`Options::max_url_bytes`] before it is recorded), the label at most
/// [`MAX_LABEL_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Why {
    /// How.
    pub source: Source,
    /// The page it was found on (its shown URL, recorded: bn-1nc4);
    /// `None` for a seed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<RecordedUrl>,
    /// The page's identity for correlation: its [`Item::seq`] (bn-1nc4: a
    /// recorded URL is display only, two pages can record alike). `None`
    /// for a seed. Not shown.
    #[serde(skip)]
    pub parent_seq: Option<u64>,
    /// The page's origin, from its raw URL (a source map's same-origin
    /// rule reads it). Not shown.
    #[serde(skip)]
    pub parent_origin: Option<url::Origin>,
    /// The link text, button label or element label, when there was one:
    /// recorded whole, then cut to [`MAX_LABEL_BYTES`]; withheld when the
    /// text was cut before it got here (bn-2sga). The avoid matcher never
    /// reads it: it reads the raw text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<RecordedText>,
}

impl Why {
    /// A reason with no page and no label.
    #[must_use]
    pub const fn new(source: Source) -> Self {
        Self {
            source,
            parent: None,
            parent_seq: None,
            parent_origin: None,
            label: None,
        }
    }

    /// Found on `parent` (its shown URL, recorded).
    #[must_use]
    pub fn on(self, parent: &Item) -> Self {
        self.on_recorded(parent, parent.recorded_url())
    }

    /// Found on `parent`, whose recorded URL is `recorded` (worked out
    /// once for a page's many links).
    #[must_use]
    pub fn on_recorded(mut self, parent: &Item, recorded: RecordedUrl) -> Self {
        self.parent = Some(recorded);
        self.parent_seq = Some(parent.seq);
        self.parent_origin = Some(parent.url.origin());
        self
    }

    /// Under this text: recorded whole, then cut to [`MAX_LABEL_BYTES`]
    /// (bn-2sga); withheld when `whole` is false (the text was cut before
    /// it got here). An empty text is none.
    #[must_use]
    pub fn label(mut self, text: &str, whole: bool) -> Self {
        let text = text.trim();
        self.label =
            (!text.is_empty()).then(|| RecordedText::record_whole(text, whole, MAX_LABEL_BYTES));
        self
    }

    fn bytes(&self) -> usize {
        let at = match &self.source {
            Source::Found {
                at: FoundAt::Key(k),
                ..
            } => k.len(),
            Source::Api { operation, .. } => operation.len(),
            _ => 0,
        };
        self.parent.as_ref().map_or(0, RecordedUrl::len)
            + self.label.as_ref().map_or(0, RecordedText::len)
            + at
    }
}

/// The request method of an item.
///
/// Links, discoveries and `GET` forms are `GET`; a `POST` form is `POST`
/// (only with [`FormsMode::All`]). The other methods come only from an
/// imported API operation ([`Frontier::push_api`], bn-35go).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Method {
    /// `GET`.
    Get,
    /// `HEAD` (an API operation).
    Head,
    /// `OPTIONS` (an API operation).
    Options,
    /// `POST` (a form, only with [`FormsMode::All`]; or an API operation).
    Post,
    /// `PUT` (an API operation).
    Put,
    /// `PATCH` (an API operation).
    Patch,
    /// `DELETE` (an API operation).
    Delete,
}

impl Method {
    /// Every method, safe ones first.
    pub const ALL: [Self; 7] = [
        Self::Get,
        Self::Head,
        Self::Options,
        Self::Post,
        Self::Put,
        Self::Patch,
        Self::Delete,
    ];

    /// The method token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }

    /// The method of this token (upper case, as `api import` stores it);
    /// `None` for any other (`TRACE`, `CONNECT`, ...).
    #[must_use]
    pub fn of(token: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_str() == token)
    }

    /// `GET`, `HEAD` or `OPTIONS`: a request that is not meant to change
    /// state on the target. Every other method may.
    #[must_use]
    pub const fn is_safe(self) -> bool {
        matches!(self, Self::Get | Self::Head | Self::Options)
    }
}

/// A hint at how to read the response (the caller still looks at its
/// content type).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Expect {
    /// A page (HTML, or whatever the content type says).
    Page,
    /// A script (`crate::discover::from_script`).
    Script,
    /// A source map (`crate::discover::from_source_map`).
    SourceMap,
    /// `robots.txt` (`crate::discover::robots`).
    Robots,
    /// A sitemap (`crate::discover::sitemap_xml`); `index_depth` is how many
    /// sitemap indexes led here (the top one is 0).
    Sitemap {
        /// Index nesting.
        index_depth: u8,
    },
}

/// A form submission an item carries.
#[derive(Clone, PartialEq, Eq)]
pub struct FormSubmission {
    /// The form's resolved action, as written in the page.
    pub action: Url,
    /// The body encoding of a `POST` (a `GET` is always the query).
    pub enctype: Enctype,
    /// The names and values sent ([`crate::html::Form::dummy_plan`]); hidden
    /// and password values are secrets (module docs).
    pub fields: Vec<PlannedField>,
}

impl fmt::Debug for FormSubmission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FormSubmission")
            .field("action", &self.action.as_str())
            .field("enctype", &self.enctype)
            .field("fields", &self.fields)
            .finish()
    }
}

impl FormSubmission {
    fn bytes(&self) -> usize {
        self.action.as_str().len()
            + self
                .fields
                .iter()
                .map(|f| f.name.len() + f.value.len())
                .sum::<usize>()
    }
}

/// The body of a request built from an imported API operation
/// ([`Frontier::push_api`], bn-35go). Built from the description's
/// examples: target text, never shown (only its length is).
#[derive(Clone, PartialEq, Eq)]
pub struct ApiBody {
    /// The bytes sent.
    pub bytes: Vec<u8>,
    /// The `Content-Type` sent with them.
    pub content_type: String,
}

impl fmt::Debug for ApiBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiBody")
            .field("bytes", &self.bytes.len())
            .field("content_type", &self.content_type)
            .finish()
    }
}

/// A request built from an imported API operation (bn-35go).
///
/// [`Frontier::push_api`] takes it. The caller resolved its URL from the
/// stored origin and the description's examples, and checked its method
/// against the crawl's method policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiEntry {
    /// The method.
    pub method: Method,
    /// The URL to request.
    pub url: Url,
    /// The body, for an operation with body fields.
    pub body: Option<ApiBody>,
    /// The method and path as the description spells it (`GET /teas/{id}`).
    pub operation: String,
    /// The stored document it was built from.
    pub document: i64,
}

/// One request to make, in the order the frontier hands them out.
#[derive(Clone, PartialEq, Eq)]
pub struct Item {
    /// 0 for the first item handed out, then 1, 2, ...
    pub seq: u64,
    /// The method.
    pub method: Method,
    /// The URL to request (for a `GET` form, with the submission's query;
    /// see [`Item::shown_url`] for output).
    pub url: Url,
    /// Links followed from a seed.
    pub depth: u64,
    /// The endpoint shape (`crate::shape`).
    pub shape: ShapeKey,
    /// Why it is here.
    pub why: Why,
    /// How to read the response.
    pub expect: Expect,
    /// The form submitted, for a form item.
    pub form: Option<FormSubmission>,
    /// The body of an API operation's request ([`Source::Api`]), when it
    /// has one.
    pub api_body: Option<ApiBody>,
}

impl fmt::Debug for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Item")
            .field("seq", &self.seq)
            .field("method", &self.method)
            .field("url", &self.shown_url())
            .field("depth", &self.depth)
            .field("shape", &self.shape)
            .field("why", &self.why)
            .field("expect", &self.expect)
            .field("form", &self.form)
            .field("api_body", &self.api_body)
            .finish()
    }
}

impl Item {
    /// A `POST` form, or an API operation whose method is not `GET`,
    /// `HEAD` or `OPTIONS`: sending it may change state on the target (an
    /// order, a message, a profile change), so the caller treats it as an
    /// action.
    #[must_use]
    pub const fn state_changing(&self) -> bool {
        !self.method.is_safe()
    }

    /// True for an item built from an imported API operation.
    #[must_use]
    pub const fn from_api(&self) -> bool {
        matches!(self.why.source, Source::Api { .. })
    }

    /// The URL for output, logs and results: for a form item, the values of
    /// hidden and password fields are replaced by `*`.
    #[must_use]
    pub fn shown_url(&self) -> String {
        shown_url(&self.url, self.form.as_ref())
    }

    /// [`Item::shown_url`] as evidence keeps it (bn-1nc4): recorded whole.
    #[must_use]
    pub fn recorded_url(&self) -> RecordedUrl {
        RecordedUrl::record(&self.shown_url())
    }

    fn bytes(&self) -> usize {
        self.url.as_str().len()
            + self.why.bytes()
            + self.form.as_ref().map_or(0, FormSubmission::bytes)
            + self.api_body.as_ref().map_or(0, ApiBody::bytes)
    }
}

/// Most `(name, value)` pairs [`ApiBody::pairs`] reads from one body.
pub const MAX_BODY_PAIRS: usize = 1024;
/// Deepest nesting [`ApiBody::pairs`] reads in a JSON body.
pub const MAX_BODY_DEPTH: usize = 32;

impl ApiBody {
    const fn bytes(&self) -> usize {
        self.bytes.len() + self.content_type.len()
    }

    /// Its `(name, value)` pairs, as the avoid rules read an HTML form's
    /// fields (review cr-nxbzl8): a form body's pairs, or every member of a
    /// JSON body at any depth (an object or array member as its name with
    /// an empty value, then what it holds; an array's items under the
    /// array's name).
    ///
    /// # Errors
    ///
    /// The rule word to refuse it by, as for a cut text: `body-unreadable`
    /// for a media type other than JSON or a form, or bytes that are not
    /// one; `body-too-complex` past [`MAX_BODY_PAIRS`] pairs or
    /// [`MAX_BODY_DEPTH`] levels. A body is never judged on part of it.
    pub fn pairs(&self) -> Result<Vec<(String, String)>, &'static str> {
        let media = self
            .content_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let mut pairs = Vec::new();
        if media == "application/x-www-form-urlencoded" {
            for (name, value) in url::form_urlencoded::parse(&self.bytes) {
                if pairs.len() >= MAX_BODY_PAIRS {
                    return Err("body-too-complex");
                }
                pairs.push((name.into_owned(), value.into_owned()));
            }
        } else if media == "application/json" || media.ends_with("+json") {
            let value: serde_json::Value =
                serde_json::from_slice(&self.bytes).map_err(|_| "body-unreadable")?;
            json_pairs("", &value, 0, &mut pairs)?;
        } else {
            return Err("body-unreadable");
        }
        Ok(pairs)
    }
}

/// The pairs of `value`, a member named `name` at `depth`
/// ([`ApiBody::pairs`]).
fn json_pairs(
    name: &str,
    value: &serde_json::Value,
    depth: usize,
    out: &mut Vec<(String, String)>,
) -> Result<(), &'static str> {
    use serde_json::Value;
    if depth > MAX_BODY_DEPTH {
        return Err("body-too-complex");
    }
    let mut push = |name: &str, text: String| {
        if out.len() >= MAX_BODY_PAIRS {
            return Err("body-too-complex");
        }
        out.push((name.to_owned(), text));
        Ok(())
    };
    match value {
        Value::Object(members) => {
            if depth > 0 {
                push(name, String::new())?;
            }
            for (key, member) in members {
                json_pairs(key, member, depth + 1, out)?;
            }
        }
        Value::Array(items) => {
            if depth > 0 {
                push(name, String::new())?;
            }
            for item in items {
                json_pairs(name, item, depth + 1, out)?;
            }
        }
        Value::String(text) => push(name, text.clone())?,
        Value::Null => push(name, String::new())?,
        Value::Bool(_) | Value::Number(_) => push(name, value.to_string())?,
    }
    Ok(())
}

/// `url` for output (see [`Item::shown_url`]).
pub(crate) fn shown_url(url: &Url, form: Option<&FormSubmission>) -> String {
    let Some(form) = form else {
        return url.as_str().to_owned();
    };
    if !form
        .fields
        .iter()
        .any(|f| matches!(f.kind, FieldKind::Hidden | FieldKind::Password))
    {
        return url.as_str().to_owned();
    }
    let mut shown = url.clone();
    if url.query().is_some() {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        for field in &form.fields {
            let secret = matches!(field.kind, FieldKind::Hidden | FieldKind::Password);
            query.append_pair(&field.name, if secret { "*" } else { &field.value });
        }
        shown.set_query(Some(&query.finish()));
    }
    shown.into()
}

/// What a push did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Queued.
    Queued,
    /// Not queued, for this reason (counted).
    Skipped(Reason),
}

impl Verdict {
    /// Queued.
    #[must_use]
    pub const fn queued(self) -> bool {
        matches!(self, Self::Queued)
    }
}

/// One skipped candidate kept as an example.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkipExample {
    /// `GET` or `POST`.
    pub method: Method,
    /// The URL as shown (for a `POST` form, its action; hidden values
    /// masked), recorded whole and then cut to [`Options::max_url_bytes`]
    /// (bn-1nc4).
    pub url: RecordedUrl,
    /// Its depth.
    pub depth: u64,
    /// Why it was a candidate.
    pub why: Why,
    /// The avoid word that matched (`destructive` only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub word: Option<String>,
}

/// The skips of one reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skips {
    /// The reason.
    pub reason: Reason,
    /// How many, exactly.
    pub count: u64,
    /// The first [`Options::max_examples`].
    pub examples: Vec<SkipExample>,
}

/// A known route (a templated discovery) for the site map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Route {
    /// The URL as written, with its pattern (`https://h/users/:id`),
    /// recorded (bn-1nc4).
    pub url: RecordedUrl,
    /// Where it was found.
    pub why: Why,
}

/// The frontier's account for `crawl status` and the job result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Summary {
    /// Items queued in all.
    pub queued: u64,
    /// Items handed out by [`Frontier::next`].
    pub handed_out: u64,
    /// Items waiting.
    pub pending: u64,
    /// Candidates not queued, all reasons.
    pub skipped: u64,
    /// Per reason with a count above 0, in [`Reason::ALL`] order.
    pub skips: Vec<Skips>,
    /// Known routes, first [`MAX_ROUTES`] in order found.
    pub routes: Vec<Route>,
    /// Routes found past [`MAX_ROUTES`].
    pub routes_dropped: u64,
    /// Pages the HTML reader cut at a cap ([`crate::html::Extract::cut`]).
    pub pages_cut: u64,
    /// Tags the HTML reader neutralised, summed.
    pub neutralized_tags: u64,
    /// Pages with more links than the HTML reader returns.
    pub links_truncated: u64,
    /// Destinations refused among the links past a page's retention cap
    /// (judged, not kept).
    pub link_refusals: u64,
    /// A page's links were not all judged: the crawl stopped
    /// (`link-evidence-incomplete`).
    pub link_evidence_incomplete: bool,
    /// Pages with more forms than the HTML reader returns.
    pub forms_truncated: u64,
    /// Discovery results cut at a cap ([`crate::discover::Discovery::truncated`]).
    pub discovery_truncated: u64,
    /// Bytes kept now (bounded by [`Options::max_kept_bytes`]).
    pub kept_bytes: u64,
}
