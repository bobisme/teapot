//! The frontier itself: the queue, the deduplication state and the counts.

use std::collections::{HashMap, HashSet, VecDeque};

use url::Url;

use super::{
    Expect, FormSubmission, FormsMode, Item, MAX_AT_BYTES, MAX_ROUTES, Method, Options,
    OptionsError, Reason, RobotsMode, Route, SkipExample, Skips, Source, Summary, Verdict, Why,
    shown_url,
};
use crate::discover::{At, Discovery, Found, MAX_SITEMAP_INDEX_DEPTH, Via, join_http_raw};
use crate::html::{Extract, FieldKind, Form, FormMethod, Link, LinkSource, urlencode};
use crate::shape::{Input, Shape};

/// The caller's scope: is this URL one the crawl may request? The engine's
/// real scope and pass check is bn-32p3's wiring; a closure
/// `|url: &Url| -> bool` is one.
pub trait InScope {
    /// True when `url` may be requested.
    fn in_scope(&self, url: &Url) -> bool;
}

impl<F: Fn(&Url) -> bool> InScope for F {
    fn in_scope(&self, url: &Url) -> bool {
        self(url)
    }
}

/// Fixed overhead charged per remembered entry, on top of its text.
const ENTRY_OVERHEAD: usize = 64;

/// `rel` tokens of a `<link>` that name a resource, not a page.
const ASSET_RELS: &[&str] = &[
    "stylesheet",
    "icon",
    "apple-touch-icon",
    "apple-touch-icon-precomposed",
    "mask-icon",
    "preconnect",
    "dns-prefetch",
];

/// File extensions (lower case) of resources with nothing to crawl.
const ASSET_EXTENSIONS: &[&str] = &[
    "css", "png", "jpg", "jpeg", "gif", "webp", "avif", "bmp", "ico", "svg", "woff", "woff2",
    "ttf", "otf", "eot", "mp3", "mp4", "webm", "ogg", "wav", "mov",
];

/// A candidate on its way in.
struct Candidate<'a> {
    method: Method,
    url: Url,
    depth: u64,
    why: Why,
    expect: Expect,
    form: Option<FormSubmission>,
    /// Extra texts the avoid list reads (form name, id, submit values).
    texts: Vec<&'a str>,
    /// What its source already says about it.
    mark: Mark,
}

/// What a candidate's source says about it before any rule runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mark {
    /// Nothing.
    Plain,
    /// A discovered route pattern.
    Templated,
    /// A `Disallow:` candidate.
    Disallowed,
    /// A stylesheet or icon `<link>`.
    AssetLink,
    /// A sitemap nested past the limit.
    TooNested,
}

impl Candidate<'_> {
    const fn get(url: Url, depth: u64, why: Why, expect: Expect) -> Self {
        Self {
            method: Method::Get,
            url,
            depth,
            why,
            expect,
            form: None,
            texts: Vec::new(),
            mark: Mark::Plain,
        }
    }

    fn shown(&self) -> String {
        match (self.method, &self.form) {
            (Method::Post, Some(form)) => form.action.as_str().to_owned(),
            _ => shown_url(&self.url, self.form.as_ref()),
        }
    }
}

/// The skips of one reason, as counted.
#[derive(Debug, Clone, Default)]
struct Bucket {
    count: u64,
    examples: Vec<SkipExample>,
}

/// The crawl frontier (module docs of `crate::crawl`).
pub struct Frontier<S> {
    options: Options,
    scope: S,
    queue: VecDeque<Item>,
    /// Request keys queued so far (`METHOD url` plus a `POST` body).
    seen: HashSet<String>,
    /// Samples queued per shape key.
    shapes: HashMap<String, u64>,
    /// `parent\nchild` pairs queued, and children per parent.
    children: HashSet<String>,
    child_counts: HashMap<String, u64>,
    kept_bytes: usize,
    queued: u64,
    handed_out: u64,
    buckets: Vec<Bucket>,
    routes: Vec<Route>,
    route_urls: HashSet<String>,
    routes_dropped: u64,
    pages_cut: u64,
    neutralized_tags: u64,
    links_truncated: u64,
    forms_truncated: u64,
    discovery_truncated: u64,
}

impl<S> std::fmt::Debug for Frontier<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Frontier")
            .field("options", &self.options)
            .field("pending", &self.queue.len())
            .field("queued", &self.queued)
            .field("handed_out", &self.handed_out)
            .finish_non_exhaustive()
    }
}

fn as_usize(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

fn as_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

impl<S: InScope> Frontier<S> {
    /// An empty frontier with these options and this scope.
    ///
    /// # Errors
    ///
    /// [`OptionsError`] when a numeric option is outside its bound.
    pub fn new(options: Options, scope: S) -> Result<Self, OptionsError> {
        options.check()?;
        Ok(Self {
            options,
            scope,
            queue: VecDeque::new(),
            seen: HashSet::new(),
            shapes: HashMap::new(),
            children: HashSet::new(),
            child_counts: HashMap::new(),
            kept_bytes: 0,
            queued: 0,
            handed_out: 0,
            buckets: vec![Bucket::default(); super::Reason::ALL.len()],
            routes: Vec::new(),
            route_urls: HashSet::new(),
            routes_dropped: 0,
            pages_cut: 0,
            neutralized_tags: 0,
            links_truncated: 0,
            forms_truncated: 0,
            discovery_truncated: 0,
        })
    }

    /// The options in force.
    pub const fn options(&self) -> &Options {
        &self.options
    }

    /// The next request, first in first out; `None` when the queue is
    /// empty (more may come after the next push). The frontier never
    /// waits: when to send is the caller's.
    #[allow(
        clippy::should_implement_trait,
        reason = "not an Iterator: it yields again after a push that follows a None"
    )]
    pub fn next(&mut self) -> Option<Item> {
        let mut item = self.queue.pop_front()?;
        self.kept_bytes = self
            .kept_bytes
            .saturating_sub(item.bytes() + ENTRY_OVERHEAD);
        item.seq = self.handed_out;
        self.handed_out += 1;
        Some(item)
    }

    /// Items waiting.
    pub fn pending(&self) -> usize {
        self.queue.len()
    }

    /// No item waits.
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// A URL the operator gave (depth 0).
    pub fn seed(&mut self, url: &Url) -> Verdict {
        self.seed_as(url.clone(), Why::new(Source::Seed), expect_for(url))
    }

    /// A URL the operator typed: parsed first (`not-http` when it does not
    /// parse as an absolute `http`/`https` URL).
    pub fn seed_str(&mut self, raw: &str) -> Verdict {
        match Url::parse(raw.trim()) {
            Ok(url) => self.seed(&url),
            Err(_) => self.skip_raw(raw, Why::new(Source::Seed)),
        }
    }

    /// The URL of a proxy-history flow that a flow filter picked (depth 0,
    /// requested with `GET` whatever the flow's method).
    pub fn seed_history(&mut self, url: &Url, flow: u64) -> Verdict {
        self.seed_as(
            url.clone(),
            Why::new(Source::History { flow }),
            expect_for(url),
        )
    }

    /// `/robots.txt` and `/sitemap.xml` of `origin`'s scheme, host and port
    /// (depth 0), read as robots and sitemap.
    pub fn seed_site_files(&mut self, origin: &Url) -> [Verdict; 2] {
        let file = |path: &str| {
            let mut url = origin.clone();
            url.set_path(path);
            url.set_query(None);
            url.set_fragment(None);
            url
        };
        [
            self.seed_as(
                file("/robots.txt"),
                Why::new(Source::SiteFile),
                Expect::Robots,
            ),
            self.seed_as(
                file("/sitemap.xml"),
                Why::new(Source::SiteFile),
                Expect::Sitemap { index_depth: 0 },
            ),
        ]
    }

    fn seed_as(&mut self, mut url: Url, why: Why, expect: Expect) -> Verdict {
        url.set_fragment(None);
        self.admit(Candidate::get(url, 0, why, expect))
    }

    /// A general `GET` candidate at `depth`.
    pub fn push(&mut self, url: &Url, depth: u64, why: Why) -> Verdict {
        let mut url = url.clone();
        url.set_fragment(None);
        let expect = expect_for(&url);
        self.admit(Candidate::get(url, depth, why, expect))
    }

    /// Every link and form of a page fetched for `parent`, in document
    /// order, and the reader's counts (cut, neutralised tags, truncation).
    /// A `form[action]` link is left to its form ([`Frontier::push_form`]),
    /// so a `POST` form's action is never fetched with `GET`. Returns how
    /// many were queued.
    pub fn push_extract(&mut self, parent: &Item, extract: &Extract) -> usize {
        if extract.cut.is_some() {
            self.pages_cut += 1;
        }
        self.neutralized_tags += as_u64(extract.stats.neutralized_tags);
        self.links_truncated += u64::from(extract.links.truncated);
        self.forms_truncated += u64::from(extract.forms.truncated);
        let mut queued = 0;
        for link in &extract.links.links {
            if link.source != LinkSource::FormAction {
                queued += usize::from(self.push_link(parent, link).queued());
            }
        }
        for form in &extract.forms.forms {
            queued += usize::from(self.push_form(parent, form).is_some_and(Verdict::queued));
        }
        queued
    }

    /// One HTML link of `parent`'s page.
    pub fn push_link(&mut self, parent: &Item, link: &Link) -> Verdict {
        let why = Why::new(Source::Link {
            element: link.source,
        })
        .on(parent)
        .label(&link.text);
        let mut url = link.url.clone();
        url.set_fragment(None);
        let expect = match link.source {
            LinkSource::Script => Expect::Script,
            LinkSource::LinkTag if link.rel.iter().any(|r| r == "modulepreload") => Expect::Script,
            _ => expect_for(&url),
        };
        let mut candidate = Candidate::get(url, parent.depth + 1, why, expect);
        if link.source == LinkSource::LinkTag
            && link.rel.iter().any(|r| ASSET_RELS.contains(&r.as_str()))
        {
            candidate.mark = Mark::AssetLink;
        }
        self.admit(candidate)
    }

    /// One HTML form of `parent`'s page: a `GET` form as its dummy
    /// submission's URL; a `POST` form skipped with `post-form`, or with
    /// [`FormsMode::All`] queued as a state-changing item. `None` for a
    /// `dialog` form, which sends nothing.
    pub fn push_form(&mut self, parent: &Item, form: &Form) -> Option<Verdict> {
        let method = match form.method {
            FormMethod::Get => Method::Get,
            FormMethod::Post => Method::Post,
            FormMethod::Dialog => return None,
        };
        let label = form
            .fields
            .iter()
            .find(|f| matches!(f.kind, FieldKind::Submit | FieldKind::Image))
            .map_or("", |f| f.value.as_str());
        let why = Why::new(Source::Form { method }).on(parent).label(label);
        let Some(action) = form.action.clone() else {
            return Some(self.skip_raw("", why));
        };
        let plan = form.dummy_plan();
        let url = match method {
            Method::Get => form.get_url(&plan).unwrap_or_else(|| action.clone()),
            Method::Post => action.clone(),
        };
        let mut texts: Vec<&str> = Vec::new();
        texts.extend(form.name.as_deref());
        texts.extend(form.id.as_deref());
        texts.extend(
            form.fields
                .iter()
                .filter(|f| matches!(f.kind, FieldKind::Submit | FieldKind::Image))
                .map(|f| f.value.as_str()),
        );
        let candidate = Candidate {
            method,
            url,
            depth: parent.depth + 1,
            why,
            expect: Expect::Page,
            form: Some(FormSubmission {
                action,
                enctype: form.enctype,
                fields: plan,
            }),
            texts,
            mark: Mark::Plain,
        };
        Some(self.admit(candidate))
    }

    /// Every candidate of one discovery result (a script, JSON, source map,
    /// `robots.txt` or sitemap fetched for `parent`), and its truncation.
    /// Returns how many were queued.
    pub fn push_discovery(&mut self, parent: &Item, discovery: &Discovery) -> usize {
        self.discovery_truncated += u64::from(discovery.truncated);
        discovery
            .found
            .iter()
            .filter(|found| self.push_found(parent, found).queued())
            .count()
    }

    /// One discovered candidate of `parent`'s document (rules of the lead,
    /// bn-1fvj): templated ones are known routes, not requests; a
    /// `Disallow:` path follows [`Options::robots`]; a sitemap index entry
    /// is read as a sitemap one level deeper, at most
    /// [`MAX_SITEMAP_INDEX_DEPTH`].
    pub fn push_found(&mut self, parent: &Item, found: &Found) -> Verdict {
        let at = match &found.at {
            At::Key(k) => At::Key(k[..k.floor_char_boundary(MAX_AT_BYTES)].to_owned()),
            At::Offset(o) => At::Offset(*o),
        };
        let why = Why::new(Source::Found {
            doc: found.doc,
            via: found.via,
            at,
        })
        .on(parent);
        let Ok(mut url) = Url::parse(&found.url) else {
            return self.skip_raw(&found.url, why);
        };
        url.set_fragment(None);
        let parent_index = match parent.expect {
            Expect::Sitemap { index_depth } => index_depth,
            _ => 0,
        };
        let (expect, too_nested) = match found.via {
            Via::RobotsSitemap => (Expect::Sitemap { index_depth: 0 }, false),
            Via::SitemapIndexEntry => {
                let depth = parent_index.saturating_add(1);
                (
                    Expect::Sitemap { index_depth: depth },
                    usize::from(depth) > MAX_SITEMAP_INDEX_DEPTH,
                )
            }
            Via::SourceMapSource => (Expect::SourceMap, false),
            _ => (expect_for(&url), false),
        };
        let mut candidate = Candidate::get(url, parent.depth + 1, why, expect);
        candidate.mark = if found.templated {
            Mark::Templated
        } else if found.via == Via::RobotsDisallow {
            Mark::Disallowed
        } else if too_nested {
            Mark::TooNested
        } else {
            Mark::Plain
        };
        self.admit(candidate)
    }

    /// A link or route found in `parent`'s rendered page (browser mode),
    /// joined against the page's URL, with the element's label for the avoid
    /// list.
    pub fn push_rendered(&mut self, parent: &Item, reference: &str, label: &str) -> Verdict {
        let why = Why::new(Source::Rendered).on(parent).label(label);
        let max = as_usize(self.options.max_url_bytes);
        match join_http_raw(&parent.url, reference, max) {
            Ok(url) => {
                let expect = expect_for(&url);
                self.admit(Candidate::get(url, parent.depth + 1, why, expect))
            }
            Err(_) => self.skip_raw(reference, why),
        }
    }

    /// The server answered `from` with a redirect to `location` (a
    /// `Location` value, joined against `from`'s URL). The target goes
    /// through every rule (scope first) and is queued at `from`'s depth with
    /// `from`'s reading hint; the caller does not follow redirects itself.
    pub fn redirected(&mut self, from: &Item, location: &str) -> Verdict {
        let why = Why::new(Source::Redirect).on(from);
        let max = as_usize(self.options.max_url_bytes);
        match join_http_raw(&from.url, location.trim(), max.saturating_mul(4)) {
            Ok(url) => self.admit(Candidate::get(url, from.depth, why, from.expect)),
            Err(_) => self.skip_raw(location, why),
        }
    }

    /// The account so far: counts, bounded examples, routes.
    pub fn summary(&self) -> Summary {
        let skips: Vec<Skips> = Reason::ALL
            .iter()
            .zip(&self.buckets)
            .filter(|(_, b)| b.count > 0)
            .map(|(reason, b)| Skips {
                reason: *reason,
                count: b.count,
                examples: b.examples.clone(),
            })
            .collect();
        Summary {
            queued: self.queued,
            handed_out: self.handed_out,
            pending: as_u64(self.queue.len()),
            skipped: self.buckets.iter().map(|b| b.count).sum(),
            skips,
            routes: self.routes.clone(),
            routes_dropped: self.routes_dropped,
            pages_cut: self.pages_cut,
            neutralized_tags: self.neutralized_tags,
            links_truncated: self.links_truncated,
            forms_truncated: self.forms_truncated,
            discovery_truncated: self.discovery_truncated,
            kept_bytes: as_u64(self.kept_bytes),
        }
    }

    /// How many candidates were skipped for `reason`.
    pub fn skipped(&self, reason: Reason) -> u64 {
        self.buckets[reason.index()].count
    }

    /// A candidate that is not a URL at all.
    fn skip_raw(&mut self, raw: &str, why: Why) -> Verdict {
        let max = as_usize(self.options.max_url_bytes);
        let shown = raw[..raw.floor_char_boundary(max)].to_owned();
        self.count(Reason::NotHttp, Method::Get, shown, 0, why, None);
        Verdict::Skipped(Reason::NotHttp)
    }

    fn count(
        &mut self,
        reason: Reason,
        method: Method,
        url: String,
        depth: u64,
        why: Why,
        word: Option<String>,
    ) {
        let max_examples = as_usize(self.options.max_examples);
        let bucket = &mut self.buckets[reason.index()];
        bucket.count += 1;
        if bucket.examples.len() < max_examples {
            bucket.examples.push(SkipExample {
                method,
                url,
                depth,
                why,
                word,
            });
        }
    }

    fn skip(&mut self, c: Candidate<'_>, reason: Reason, word: Option<String>) -> Verdict {
        let mut shown = c.shown();
        let max = as_usize(self.options.max_url_bytes);
        if shown.len() > max {
            shown.truncate(shown.floor_char_boundary(max));
        }
        self.count(reason, c.method, shown, c.depth, c.why, word);
        Verdict::Skipped(reason)
    }

    /// The rules that look at the candidate alone, in the documented order
    /// (`not-http` to `depth`); the avoid word for `destructive`.
    fn rule(&self, c: &Candidate<'_>) -> Option<(Reason, Option<String>)> {
        let o = &self.options;
        let reason = if !matches!(c.url.scheme(), "http" | "https") || c.url.host_str().is_none() {
            Reason::NotHttp
        } else if c.url.as_str().len() > as_usize(o.max_url_bytes) {
            Reason::TooLong
        } else if !self.scope.in_scope(&c.url) {
            Reason::OutOfScope
        } else if c.mark == Mark::Templated {
            Reason::Templated
        } else if c.mark == Mark::Disallowed && o.robots == RobotsMode::List {
            Reason::RobotsDisallowed
        } else if c.mark == Mark::TooNested {
            Reason::SitemapDepth
        } else if c.mark == Mark::AssetLink || is_asset(&c.url) {
            Reason::Asset
        } else if let Some(word) = self.destructive(c) {
            return Some((Reason::Destructive, Some(word)));
        } else if c.method == Method::Post && o.forms == FormsMode::Get {
            Reason::PostForm
        } else if c.depth > o.max_depth {
            Reason::Depth
        } else {
            return None;
        };
        Some((reason, None))
    }

    fn admit(&mut self, c: Candidate<'_>) -> Verdict {
        if let Some((reason, word)) = self.rule(&c) {
            if reason == Reason::Templated {
                self.route(&c);
            }
            return self.skip(c, reason, word);
        }
        let o = &self.options;
        let body = c
            .form
            .as_ref()
            .filter(|_| c.method == Method::Post)
            .map(|f| urlencode(&f.fields));
        let key = match &body {
            Some(body) => format!("{} {}\n{body}", c.method.as_str(), c.url),
            None => format!("{} {}", c.method.as_str(), c.url),
        };
        if self.seen.contains(&key) {
            return self.skip(c, Reason::Duplicate, None);
        }
        if self.queued >= o.max_pages {
            return self.skip(c, Reason::PageLimit, None);
        }
        let method = c.method.as_str().as_bytes();
        let Some(mut input) = Input::from_url(method, &c.url) else {
            return self.skip(c, Reason::NotHttp, None);
        };
        if let Some(body) = &body {
            input.content_type = Some(b"application/x-www-form-urlencoded");
            input.body = body.as_bytes();
        }
        let shape = Shape::of(&input);
        let shape_key = shape.key().clone();
        let samples = self.shapes.get(shape_key.as_str()).copied().unwrap_or(0);
        if samples >= o.per_shape {
            return self.skip(c, Reason::ShapeSeen, None);
        }
        let sibling = sibling_key(&shape);
        let new_child = sibling
            .as_ref()
            .is_some_and(|(pair, _)| !self.children.contains(pair));
        if let Some((_, parent)) = &sibling
            && new_child
            && self.child_counts.get(parent).copied().unwrap_or(0) >= sibling_cap(&shape, o)
        {
            return self.skip(c, Reason::SiblingCap, None);
        }
        let item_bytes = c.url.as_str().len()
            + c.why.bytes()
            + c.form.as_ref().map_or(0, FormSubmission::bytes)
            + ENTRY_OVERHEAD;
        let mut remembered = key.len() + ENTRY_OVERHEAD;
        if samples == 0 {
            remembered += shape_key.as_str().len() + ENTRY_OVERHEAD;
        }
        if let Some((pair, parent)) = sibling.as_ref().filter(|_| new_child) {
            remembered += pair.len() + parent.len() + 2 * ENTRY_OVERHEAD;
        }
        if as_u64(self.seen.len()) >= o.max_seen
            || as_u64(self.kept_bytes + remembered + item_bytes) > o.max_kept_bytes
        {
            return self.skip(c, Reason::MemoryFull, None);
        }
        if as_u64(self.queue.len()) >= o.max_queue {
            return self.skip(c, Reason::QueueFull, None);
        }
        // Queued: remember it.
        self.kept_bytes += remembered + item_bytes;
        self.seen.insert(key);
        *self
            .shapes
            .entry(shape_key.as_str().to_owned())
            .or_insert(0) += 1;
        if let Some((pair, parent)) = sibling.filter(|_| new_child) {
            self.children.insert(pair);
            *self.child_counts.entry(parent).or_insert(0) += 1;
        }
        self.queued += 1;
        self.queue.push_back(Item {
            seq: 0,
            method: c.method,
            url: c.url,
            depth: c.depth,
            shape: shape_key,
            why: c.why,
            expect: c.expect,
            form: c.form,
        });
        Verdict::Queued
    }

    /// The avoid word a candidate holds, if any.
    fn destructive(&self, c: &Candidate<'_>) -> Option<String> {
        let avoid = &self.options.avoid;
        if avoid.is_empty() {
            return None;
        }
        let by_url = c
            .form
            .as_ref()
            .and_then(|f| avoid.match_url(&f.action))
            .or_else(|| {
                // A form's own query values come from the page and the dummy
                // plan; only its action and names are read.
                if c.form.is_some() {
                    None
                } else {
                    avoid.match_url(&c.url)
                }
            });
        by_url
            .or_else(|| c.why.label.as_deref().and_then(|l| avoid.match_text(l)))
            .or_else(|| c.texts.iter().find_map(|t| avoid.match_text(t)))
            .or_else(|| {
                c.form.as_ref().and_then(|f| {
                    f.fields
                        .iter()
                        .filter(|p| !matches!(p.kind, FieldKind::Hidden | FieldKind::Password))
                        .find_map(|p| avoid.match_text(&p.name))
                })
            })
            .map(str::to_owned)
    }

    /// Keep a templated discovery as a known route.
    fn route(&mut self, c: &Candidate<'_>) {
        let url = c.url.as_str();
        if self.route_urls.contains(url) {
            return;
        }
        let bytes = url.len() + c.why.bytes() + 2 * ENTRY_OVERHEAD;
        if self.routes.len() >= MAX_ROUTES
            || as_u64(self.kept_bytes + bytes) > self.options.max_kept_bytes
        {
            self.routes_dropped += 1;
            return;
        }
        self.kept_bytes += bytes;
        self.route_urls.insert(url.to_owned());
        self.routes.push(Route {
            url: url.to_owned(),
            why: c.why.clone(),
        });
    }
}

/// `(parent \n child, parent)` of a shape for the sibling cap: the shape's
/// method, scheme, host, port and template without its last segment, and
/// that segment. `None` for the root (no parent).
pub(super) fn sibling_key(shape: &Shape) -> Option<(String, String)> {
    let (dir, last) = shape.template().rsplit_once('/')?;
    if last.is_empty() {
        return None;
    }
    let parent = format!(
        "{} {}://{}:{}{dir}/",
        shape.method(),
        shape.scheme(),
        shape.host(),
        shape.port()
    );
    Some((format!("{parent}\n{last}"), parent))
}

/// The sibling cap for a shape's parent: [`Options::root_siblings`] when the
/// parent is the root path `/`, [`Options::siblings`] elsewhere.
pub(super) fn sibling_cap(shape: &Shape, options: &Options) -> u64 {
    let at_root = shape
        .template()
        .rsplit_once('/')
        .is_some_and(|(dir, _)| dir.is_empty());
    if at_root {
        options.root_siblings
    } else {
        options.siblings
    }
}

/// The reading hint a URL's extension gives.
fn expect_for(url: &Url) -> Expect {
    match extension(url).as_deref() {
        Some("js" | "mjs") => Expect::Script,
        Some("map") => Expect::SourceMap,
        _ => Expect::Page,
    }
}

/// A stylesheet, image, font or media file by its extension.
fn is_asset(url: &Url) -> bool {
    extension(url).is_some_and(|e| ASSET_EXTENSIONS.contains(&e.as_str()))
}

/// The last path segment's extension, lower case (1 to 5 letters or
/// digits).
fn extension(url: &Url) -> Option<String> {
    let last = url.path().rsplit('/').next()?;
    let (_, ext) = last.rsplit_once('.')?;
    (1..=5)
        .contains(&ext.len())
        .then(|| ext.to_ascii_lowercase())
        .filter(|e| e.bytes().all(|b| b.is_ascii_alphanumeric()))
}
