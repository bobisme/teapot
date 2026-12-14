//! The frontier itself: the queue, the deduplication state and the counts.

use std::collections::{HashMap, HashSet, VecDeque};

use url::Url;

use super::{
    ApiBody, ApiEntry, Expect, FormSubmission, FormsMode, FoundAt, Item, MAX_LABEL_BYTES,
    MAX_ROUTES, Method, Options, OptionsError, Reason, RobotsMode, Route, SkipExample, Skips,
    Source, Summary, Verdict, Why, shown_url,
};
use crate::discover::{Discovery, Found, MAX_SITEMAP_INDEX_DEPTH, Via, join_http_raw};
use crate::html::{Extract, FieldKind, Form, FormMethod, Link, LinkSource, Refusal, urlencode};
use crate::redact::{RecordedText, RecordedUrl};
use crate::shape::{Input, Shape};

// Steps of the queue passes and refusal bookkeeping, counted for tests.
#[cfg(test)]
thread_local! {
    pub(super) static WORK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Counts `n` steps of work (tests only).
#[cfg(test)]
fn work(n: usize) {
    WORK.with(|w| w.set(w.get() + n));
}

/// Counts `n` steps of work (tests only).
#[cfg(not(test))]
const fn work(_: usize) {}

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
    /// An API operation's body ([`Frontier::push_api`]).
    api_body: Option<ApiBody>,
    /// Extra texts the avoid list reads, whole (a link's text, a form's
    /// name, id and submit values): never the cut display label.
    texts: Vec<&'a str>,
    /// A text the avoid list should read was cut before it got here (a
    /// cap): the candidate is refused, not judged on what is left.
    text_cut: bool,
    /// A label reference (`aria-labelledby`) names no element: the text
    /// cannot be read in full, so the candidate is refused
    /// (`label-unresolved`).
    text_unresolved: bool,
    /// What its source already says about it.
    mark: Mark,
    /// The display label as the avoid matcher has always read it: the raw
    /// text, trimmed and cut to [`MAX_LABEL_BYTES`] (bn-2sga: the kept
    /// [`Why::label`] is recorded, and judgement never reads recorded
    /// text).
    label: Option<&'a str>,
}

impl Candidate<'_> {
    /// The body this request sends and its content type: a POST form's
    /// fields, URL-encoded, or an API operation's body. It is part of the
    /// dedupe key and of the shape.
    fn body(&self) -> Option<(String, &str)> {
        if let Some(form) = self.form.as_ref().filter(|_| self.method == Method::Post) {
            return Some((urlencode(&form.fields), "application/x-www-form-urlencoded"));
        }
        self.api_body.as_ref().map(|b| {
            (
                String::from_utf8_lossy(&b.bytes).into_owned(),
                b.content_type.as_str(),
            )
        })
    }
}

/// The raw label the matcher reads ([`Candidate::label`]).
fn judged_label(text: &str) -> Option<&str> {
    let text = text.trim();
    (!text.is_empty()).then(|| &text[..text.floor_char_boundary(MAX_LABEL_BYTES)])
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
    /// An imported API operation: the operator chose the list, so the
    /// per-shape and sibling caps (made for links of unknown number) do not
    /// thin it; every other rule holds.
    Api,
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
            api_body: None,
            texts: Vec::new(),
            text_cut: false,
            text_unresolved: false,
            mark: Mark::Plain,
            label: None,
        }
    }

    /// The candidate as evidence keeps it (bn-1nc4): its shown URL (a
    /// `POST` form's action), recorded whole, then cut to `max` bytes.
    fn recorded(&self, max: usize) -> RecordedUrl {
        match (self.method, &self.form) {
            (Method::Post, Some(form)) => RecordedUrl::record_cut(form.action.as_str(), max),
            _ => RecordedUrl::record_cut(&shown_url(&self.url, self.form.as_ref()), max),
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
    /// Live queued items by destination (`refusal_key`). A refusal takes its
    /// entry out in O(1) and counts the items as `withdrawn`. The key is
    /// charged to `kept_bytes` while the entry exists.
    waiting: HashMap<String, usize>,
    /// Items still in `queue` whose destination was refused: not pending,
    /// never handed out, but still stored, so still charged to `kept_bytes`
    /// and `max_queue` until they are skipped at the front or the queue is
    /// compacted (when they are over half of it).
    withdrawn: usize,
    /// Request keys queued so far (`METHOD url` plus a `POST` body).
    seen: HashSet<String>,
    /// Destinations refused anywhere in the crawl (normalized URL, no method
    /// and no body, to the avoid rule): a destination refused on one page is not queued from another
    /// page where its label is neutral, and one queued before it was refused
    /// is dropped if it is not yet handed out. Bounded by `max_seen`.
    refused: HashMap<String, String>,
    /// A refusal could not be remembered (`refused` was full): from then on
    /// no new destination is admitted (`memory-full`), so a forgotten
    /// refusal can never let its destination through.
    refused_full: bool,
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
    /// Destinations refused among links past a page's retention cap.
    link_refusals: u64,
    /// A page's links were not all judged: nothing more is queued or handed
    /// out (`link-evidence-incomplete`).
    link_evidence_incomplete: bool,
    forms_truncated: u64,
    discovery_truncated: u64,
    /// The last parent's recorded URL, by its sequence number and URL: a
    /// page's links all name one parent, recorded once (bn-1nc4).
    parent_recorded: Option<(u64, String, RecordedUrl)>,
}

impl<S> std::fmt::Debug for Frontier<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Frontier")
            .field("options", &self.options)
            .field("pending", &(self.queue.len() - self.withdrawn))
            .field("queued", &self.queued)
            .field("handed_out", &self.handed_out)
            .finish_non_exhaustive()
    }
}

/// The key a request is deduplicated by: `METHOD url`, and for a `POST` form
/// the body.
fn request_key(method: Method, url: &Url, body: Option<&str>) -> String {
    body.map_or_else(
        || format!("{} {url}", method.as_str()),
        |body| format!("{} {url}\n{body}", method.as_str()),
    )
}

/// The key a refusal is kept by: the URL without its fragment, whatever the
/// method or the body (a destination refused is refused for all of them).
fn refusal_key(url: &Url) -> String {
    let mut url = url.clone();
    url.set_fragment(None);
    url.to_string()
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
            waiting: HashMap::new(),
            withdrawn: 0,
            seen: HashSet::new(),
            refused: HashMap::new(),
            refused_full: false,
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
            link_refusals: 0,
            link_evidence_incomplete: false,
            forms_truncated: 0,
            discovery_truncated: 0,
            parent_recorded: None,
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
        if self.link_evidence_incomplete {
            return None;
        }
        let mut item = loop {
            let item = self.queue.pop_front()?;
            work(1);
            self.kept_bytes = self
                .kept_bytes
                .saturating_sub(item.bytes() + ENTRY_OVERHEAD);
            if self.refused.contains_key(&refusal_key(&item.url)) {
                // Refused after it was queued: already out of the counts.
                self.withdrawn = self.withdrawn.saturating_sub(1);
                continue;
            }
            break item;
        };
        self.unwait(&refusal_key(&item.url));
        item.seq = self.handed_out;
        self.handed_out += 1;
        Some(item)
    }

    /// Items waiting.
    pub fn pending(&self) -> usize {
        self.queue.len() - self.withdrawn
    }

    /// No item waits.
    pub fn is_empty(&self) -> bool {
        self.pending() == 0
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

    /// A request built from an imported API operation (bn-35go), at depth
    /// 0, read by its content type. It meets every rule a link meets, in
    /// the same order (`not-http`, `too-long`, `out-of-scope`, `asset`,
    /// `destructive`, `duplicate`, `page-limit`, `memory-full`,
    /// `queue-full`), except the per-shape and sibling caps: the operator
    /// chose the list. Its method is the caller's to allow; a state-changing
    /// one counts as [`Item::state_changing`]. Two entries with the same
    /// method, URL and body are one request (`duplicate`).
    pub fn push_api(&mut self, entry: &ApiEntry) -> Verdict {
        let mut url = entry.url.clone();
        url.set_fragment(None);
        let why = Why::new(Source::Api {
            operation: RecordedText::record_cut(&entry.operation, MAX_LABEL_BYTES),
            document: entry.document,
        });
        let mut candidate = Candidate::get(url, 0, why, Expect::Page);
        candidate.method = entry.method;
        candidate.api_body.clone_from(&entry.body);
        candidate.mark = Mark::Api;
        self.admit(candidate)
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
        // A cap limits what is kept, never what is judged: the links past
        // it were judged by the reader, and only the refused are here.
        for refusal in &extract.links.refusals {
            self.link_refusals += 1;
            let why = if refusal.form {
                Why::new(Source::Form {
                    method: refusal.method,
                })
            } else {
                Why::new(Source::Link {
                    element: LinkSource::Anchor,
                })
            };
            let why = self.on(why, parent);
            // bn-1nc4: the refusal is decided on the whole URL; the evidence
            // kept is the whole URL recorded, then cut.
            let max = as_usize(self.options.max_url_bytes);
            let shown = RecordedUrl::record_cut(refusal.url.as_str(), max);
            self.count(
                Reason::Destructive,
                refusal.method,
                shown,
                parent.depth + 1,
                why,
                Some(refusal.rule.clone()),
            );
            self.refuse_url(&refusal.url, &refusal.rule);
        }
        if extract.links.refusals_cut {
            self.set_link_evidence_incomplete();
        }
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
        });
        // bn-2sga: the kept label is recorded from the whole text the
        // matcher reads (`full_text`, else the display text it equals);
        // when even that was cut, it is withheld.
        let whole = link.full_text.as_deref().unwrap_or(&link.text);
        let why = self.on(why, parent).label(whole, !link.text_cut);
        let mut url = link.url.clone();
        url.set_fragment(None);
        let expect = match link.source {
            LinkSource::Script => Expect::Script,
            LinkSource::LinkTag if link.rel.iter().any(|r| r == "modulepreload") => Expect::Script,
            _ => expect_for(&url),
        };
        let mut candidate = Candidate::get(url, parent.depth + 1, why, expect);
        candidate.label = judged_label(&link.text);
        candidate
            .texts
            .push(link.full_text.as_deref().unwrap_or(&link.text));
        candidate.text_cut = link.text_cut;
        candidate
            .texts
            .extend(link.other_texts.iter().map(String::as_str));
        candidate.text_unresolved = link.text_unresolved;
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
        // A submit control's `value` is read whole.
        let why = self
            .on(Why::new(Source::Form { method }), parent)
            .label(label, true);
        let Some(action) = form.action.clone() else {
            return Some(self.skip_raw("", why));
        };
        let mut candidate = Self::form_candidate(form, method, action, why, parent.depth + 1);
        candidate.label = judged_label(label);
        Some(self.admit(candidate))
    }

    /// The candidate a form's submission is, for [`Frontier::push_form`] and
    /// [`Frontier::form_refusal`].
    fn form_candidate(
        form: &Form,
        method: Method,
        action: Url,
        why: Why,
        depth: u64,
    ) -> Candidate<'_> {
        let plan = form.dummy_plan();
        let url = match method {
            Method::Get => form.get_url(&plan).unwrap_or_else(|| action.clone()),
            _ => action.clone(),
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
        // What a person or a screen reader reads on each button of the form.
        let buttons = || {
            form.fields.iter().filter(|f| {
                matches!(
                    f.kind,
                    FieldKind::Submit | FieldKind::Image | FieldKind::Button
                )
            })
        };
        texts.extend(buttons().map(|f| f.label.as_str()));
        let text_cut = buttons().any(|f| f.label_cut);
        let text_unresolved = buttons().any(|f| f.label_unresolved);
        Candidate {
            method,
            url,
            depth,
            why,
            expect: Expect::Page,
            form: Some(FormSubmission {
                action,
                enctype: form.enctype,
                fields: plan,
            }),
            api_body: None,
            texts,
            text_cut,
            text_unresolved,
            mark: Mark::Plain,
            label: None,
        }
    }

    /// The refusals a form past a page's cap earns, judged as
    /// [`Frontier::push_form`] would judge it: its submission and the
    /// action's own address (a link to the action is the same destination).
    /// None for a form that is fine (or sends nothing).
    #[must_use]
    pub fn form_refusal(&self, form: &Form) -> Vec<Refusal> {
        let method = match form.method {
            FormMethod::Get => Method::Get,
            FormMethod::Post => Method::Post,
            FormMethod::Dialog => return Vec::new(),
        };
        let Some(action) = form.action.clone() else {
            return Vec::new();
        };
        let why = Why::new(Source::Form { method });
        let c = Self::form_candidate(form, method, action, why, 1);
        let Some(rule) = self.destructive(&c) else {
            return Vec::new();
        };
        let body = (method == Method::Post)
            .then(|| c.form.as_ref().map(|f| urlencode(&f.fields)))
            .flatten();
        let mut out = vec![Refusal {
            method,
            url: c.url.clone(),
            body,
            rule: rule.clone(),
            form: true,
        }];
        if let Some(f) = &c.form {
            let mut address = f.action.clone();
            address.set_fragment(None);
            out.push(Refusal {
                method: Method::Get,
                url: address,
                body: None,
                rule,
                form: true,
            });
        }
        out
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
        let why = Why::new(Source::Found {
            doc: found.doc,
            via: found.via,
            at: FoundAt::of(&found.at),
        });
        let why = self.on(why, parent);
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
    /// list. `label` is a whole text (it is recorded for the kept
    /// [`Why::label`]).
    pub fn push_rendered(&mut self, parent: &Item, reference: &str, label: &str) -> Verdict {
        let why = self
            .on(Why::new(Source::Rendered), parent)
            .label(label, true);
        let max = as_usize(self.options.max_url_bytes);
        match join_http_raw(&parent.url, reference, max) {
            Ok(url) => {
                let expect = expect_for(&url);
                let mut candidate = Candidate::get(url, parent.depth + 1, why, expect);
                candidate.label = judged_label(label);
                candidate.texts.push(label);
                self.admit(candidate)
            }
            Err(_) => self.skip_raw(reference, why),
        }
    }

    /// The server answered `from` with a redirect to `location` (a
    /// `Location` value, joined against `from`'s URL). The target goes
    /// through every rule (scope first) and is queued at `from`'s depth with
    /// `from`'s reading hint; the caller does not follow redirects itself.
    pub fn redirected(&mut self, from: &Item, location: &str) -> Verdict {
        let why = self.on(Why::new(Source::Redirect), from);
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
            pending: as_u64(self.pending()),
            skipped: self.buckets.iter().map(|b| b.count).sum(),
            skips,
            routes: self.routes.clone(),
            routes_dropped: self.routes_dropped,
            pages_cut: self.pages_cut,
            neutralized_tags: self.neutralized_tags,
            links_truncated: self.links_truncated,
            link_refusals: self.link_refusals,
            link_evidence_incomplete: self.link_evidence_incomplete,
            forms_truncated: self.forms_truncated,
            discovery_truncated: self.discovery_truncated,
            kept_bytes: as_u64(self.kept_bytes),
        }
    }

    /// How many candidates were skipped for `reason`.
    pub fn skipped(&self, reason: Reason) -> u64 {
        self.buckets[reason.index()].count
    }

    /// A candidate that is not a URL at all: the text kept is recorded
    /// whole, then cut (bn-1nc4).
    fn skip_raw(&mut self, raw: &str, why: Why) -> Verdict {
        let max = as_usize(self.options.max_url_bytes);
        let shown = RecordedUrl::record_cut(raw, max);
        self.count(Reason::NotHttp, Method::Get, shown, 0, why, None);
        Verdict::Skipped(Reason::NotHttp)
    }

    fn count(
        &mut self,
        reason: Reason,
        method: Method,
        url: RecordedUrl,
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
        // bn-1nc4: recorded whole, then cut.
        let shown = c.recorded(as_usize(self.options.max_url_bytes));
        self.count(reason, c.method, shown, c.depth, c.why, word);
        Verdict::Skipped(reason)
    }

    /// `why`, found on `parent`: its recorded URL, recorded once for all
    /// the candidates of one page (bn-1nc4).
    fn on(&mut self, why: Why, parent: &Item) -> Why {
        let url = parent.url.as_str();
        if let Some((seq, at, recorded)) = &self.parent_recorded
            && *seq == parent.seq
            && at == url
            && parent.form.is_none()
        {
            return why.on_recorded(parent, recorded.clone());
        }
        let recorded = parent.recorded_url();
        if parent.form.is_none() {
            self.parent_recorded = Some((parent.seq, url.to_owned(), recorded.clone()));
        }
        why.on_recorded(parent, recorded)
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
        } else if c.method == Method::Post && c.form.is_some() && o.forms == FormsMode::Get {
            Reason::PostForm
        } else if c.depth > o.max_depth {
            Reason::Depth
        } else {
            return None;
        };
        Some((reason, None))
    }

    /// A destination is refused if ANY occurrence of it is refused:
    /// remember `c`'s for every other page and queue entry. A form's own
    /// address is refused as well: a link to it is the same destination.
    ///
    /// An API request is judged as one request (bn-35go): its body refused
    /// does not make a GET of its URL the same request, and taking back
    /// queued API requests would make the confirmed estimate wrong. The
    /// refusals of other sources still apply to it.
    fn remember_refusal(&mut self, c: &Candidate<'_>, word: &str) {
        if c.mark == Mark::Api {
            return;
        }
        self.refuse_url(&c.url, word);
        if let Some(form) = &c.form {
            self.refuse_url(&form.action, word);
        }
    }

    fn admit(&mut self, c: Candidate<'_>) -> Verdict {
        let body = c.body();
        let key = request_key(c.method, &c.url, body.as_ref().map(|(b, _)| b.as_str()));
        if let Some((reason, word)) = self.rule(&c) {
            if reason == Reason::Templated {
                self.route(&c);
            }
            if reason == Reason::Destructive
                && let Some(word) = &word
            {
                self.remember_refusal(&c, word);
            }
            return self.skip(c, reason, word);
        }
        if let Some(word) = self.refused.get(&refusal_key(&c.url)).cloned() {
            return self.skip(c, Reason::Destructive, Some(word));
        }
        let o = &self.options;
        if self.seen.contains(&key) {
            return self.skip(c, Reason::Duplicate, None);
        }
        if self.refused_full || self.link_evidence_incomplete {
            return self.skip(c, Reason::MemoryFull, None);
        }
        if self.queued >= o.max_pages {
            return self.skip(c, Reason::PageLimit, None);
        }
        let method = c.method.as_str().as_bytes();
        let Some(mut input) = Input::from_url(method, &c.url) else {
            return self.skip(c, Reason::NotHttp, None);
        };
        if let Some((body, content_type)) = &body {
            input.content_type = Some(content_type.as_bytes());
            input.body = body.as_bytes();
        }
        let shape = Shape::of(&input);
        let shape_key = shape.key().clone();
        let samples = self.shapes.get(shape_key.as_str()).copied().unwrap_or(0);
        let capped = c.mark != Mark::Api;
        if capped && samples >= o.per_shape {
            return self.skip(c, Reason::ShapeSeen, None);
        }
        let sibling = sibling_key(&shape);
        let new_child = sibling
            .as_ref()
            .is_some_and(|(pair, _)| !self.children.contains(pair));
        if let Some((_, parent)) = &sibling
            && capped
            && new_child
            && self.child_counts.get(parent).copied().unwrap_or(0) >= sibling_cap(&shape, o)
        {
            return self.skip(c, Reason::SiblingCap, None);
        }
        let item_bytes = c.url.as_str().len()
            + c.why.bytes()
            + c.form.as_ref().map_or(0, FormSubmission::bytes)
            + c.api_body.as_ref().map_or(0, ApiBody::bytes)
            + ENTRY_OVERHEAD;
        let rkey = refusal_key(&c.url);
        let mut remembered = key.len() + ENTRY_OVERHEAD + self.waiting_charge(&rkey);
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
        *self.waiting.entry(rkey).or_insert(0) += 1;
        self.queue.push_back(Item {
            seq: 0,
            method: c.method,
            url: c.url,
            depth: c.depth,
            shape: shape_key,
            why: c.why,
            expect: c.expect,
            form: c.form,
            api_body: c.api_body,
        });
        Verdict::Queued
    }

    /// What a first item for the destination `key` adds to the memory kept.
    fn waiting_charge(&self, key: &str) -> usize {
        if self.waiting.contains_key(key) {
            0
        } else {
            key.len() + ENTRY_OVERHEAD
        }
    }

    /// An item for the destination `key` left the queue live.
    fn unwait(&mut self, key: &str) {
        if let Some(count) = self.waiting.get_mut(key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.waiting.remove(key);
                self.kept_bytes = self.kept_bytes.saturating_sub(key.len() + ENTRY_OVERHEAD);
            }
        }
    }

    /// Drops the withdrawn items from the queue in one pass once they are
    /// over half of it: O(1) amortised per refusal, and the stored items
    /// stay within twice the visible ones.
    fn compact(&mut self) {
        if self.withdrawn * 2 <= self.queue.len() {
            return;
        }
        let mut freed = 0_usize;
        let refused = &self.refused;
        self.queue.retain(|i| {
            work(1);
            let dead = refused.contains_key(&refusal_key(&i.url));
            if dead {
                freed += i.bytes() + ENTRY_OVERHEAD;
            }
            !dead
        });
        self.kept_bytes = self.kept_bytes.saturating_sub(freed);
        self.withdrawn = 0;
    }

    /// A destination refused: remembered by its URL, for every method and
    /// body, and taken out of the queue if it is waiting there in any variant
    /// (one already handed out cannot be taken back). O(1): the queue is
    /// never scanned, its items for the destination are counted out now and
    /// skipped when they come to the front ([`Frontier::next`]).
    fn refuse_url(&mut self, url: &Url, word: &str) {
        work(1);
        // Refusal capacity exhausted: terminal, nothing more to do.
        if self.refused_full {
            return;
        }
        let key = refusal_key(url);
        if self.refused.contains_key(&key) {
            return;
        }
        let charge = key.len() + word.len() + ENTRY_OVERHEAD;
        if as_u64(self.refused.len()) < self.options.max_seen
            && as_u64(self.kept_bytes + charge) <= self.options.max_kept_bytes
        {
            if let Some(count) = self.waiting.remove(&key) {
                self.withdrawn += count;
                self.queued = self.queued.saturating_sub(as_u64(count));
                self.kept_bytes = self.kept_bytes.saturating_sub(key.len() + ENTRY_OVERHEAD);
            }
            self.kept_bytes += charge;
            self.refused.insert(key, word.to_owned());
            self.compact();
            return;
        }
        // The refusal does not fit: nothing left to send can be vetted
        // against it. The whole queue goes at once, nothing is admitted
        // from here on (`link-evidence-incomplete`, `memory-full`), and no
        // later refusal scans anything.
        self.refused_full = true;
        self.set_link_evidence_incomplete();
    }

    /// A page's links were not all judged (a cap cut the reading): the
    /// crawl stops, what is queued and not sent is withdrawn, and nothing
    /// more is admitted (`link-evidence-incomplete`).
    pub fn set_link_evidence_incomplete(&mut self) {
        self.link_evidence_incomplete = true;
        let live: usize = self.waiting.values().sum();
        self.queued = self.queued.saturating_sub(as_u64(live));
        let mut freed: usize = self.waiting.keys().map(|k| k.len() + ENTRY_OVERHEAD).sum();
        freed += self
            .queue
            .iter()
            .map(|i| i.bytes() + ENTRY_OVERHEAD)
            .sum::<usize>();
        self.kept_bytes = self.kept_bytes.saturating_sub(freed);
        self.waiting.clear();
        self.queue.clear();
        self.withdrawn = 0;
    }

    /// Whether a page's links were not all judged
    /// ([`Frontier::set_link_evidence_incomplete`]).
    #[must_use]
    pub const fn link_evidence_incomplete(&self) -> bool {
        self.link_evidence_incomplete
    }

    /// A destination the browser crawl refused on a page (`url` as the page
    /// links to it): refused for the whole crawl, as in `admit`.
    pub fn refuse(&mut self, url: &Url, word: &str) {
        self.refuse_url(url, word);
    }

    /// The avoid word a candidate holds, if any.
    fn destructive(&self, c: &Candidate<'_>) -> Option<String> {
        let avoid = &self.options.avoid;
        if avoid.is_empty() {
            return None;
        }
        // A form's action, and for a GET form the exact URL a submit loads
        // (its query is the page's fields and the dummy plan): a state change
        // in a hidden field is as risky as one in a link. A POST form's
        // body is read as pairs below.
        let by_url = c
            .form
            .as_ref()
            .and_then(|f| avoid.match_url(&f.action))
            .or_else(|| {
                if c.form.is_none() || c.method == Method::Get {
                    avoid.match_url(&c.url)
                } else {
                    None
                }
            });
        // Every form submission, GET and POST: its names and values (hidden
        // ones too) are read as a URL's query is.
        let by_pairs = c.form.as_ref().and_then(|f| {
            avoid.form_pairs_hit(
                f.fields
                    .iter()
                    .filter(|p| p.kind != FieldKind::Password)
                    .map(|p| (p.name.as_str(), p.value.as_str())),
            )
        });
        // An API operation's body (review cr-nxbzl8): its pairs are read by
        // the same matcher and the same setting rule as a form's, and one
        // that cannot be read in full is refused.
        let api_pairs = c.api_body.as_ref().map(ApiBody::pairs);
        let by_api = match &api_pairs {
            None => None,
            Some(Err(word)) => Some(*word),
            Some(Ok(pairs)) => avoid
                .form_pairs_hit(pairs.iter().map(|(n, v)| (n.as_str(), v.as_str())))
                .or_else(|| pairs.iter().find_map(|(n, _)| avoid.match_field(n))),
        };
        let hit = by_url
            .or(by_pairs)
            .or(by_api)
            .or_else(|| self.state_form(c))
            .or_else(|| c.label.and_then(|l| avoid.match_text(l)))
            .or_else(|| c.texts.iter().find_map(|t| avoid.match_text(t)))
            .or_else(|| {
                c.form.as_ref().and_then(|f| {
                    f.fields
                        .iter()
                        .filter(|p| !matches!(p.kind, FieldKind::Hidden | FieldKind::Password))
                        .find_map(|p| avoid.match_text(&p.name))
                })
            })
            .map(str::to_owned);
        // A word found stands; a text cut before the matcher got it (also
        // when the matcher itself could not read all that was left), or a
        // label reference that names nothing, is not judged clean.
        match hit.as_deref() {
            Some("url-too-long" | "url-too-complex") | None if c.text_cut => {
                Some("label-too-long".to_owned())
            }
            None if c.text_unresolved => Some("label-unresolved".to_owned()),
            _ => hit,
        }
    }

    /// The state rule a form trips (`avoid.rs`, "State rules"): a `GET` form
    /// with a password field (`password-form`; a password change or a login
    /// sent in the URL), or a field named like a setting (`setting`).
    fn state_form(&self, c: &Candidate<'_>) -> Option<&'static str> {
        let avoid = &self.options.avoid;
        let form = c.form.as_ref()?;
        if !avoid.state_rules() {
            return None;
        }
        if c.method == Method::Get && form.fields.iter().any(|p| p.kind == FieldKind::Password) {
            return Some("password-form");
        }
        form.fields.iter().find_map(|p| avoid.match_field(&p.name))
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
            url: RecordedUrl::record(url),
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

#[cfg(test)]
impl<S> Frontier<S> {
    /// Items stored, withdrawn ones included.
    pub(super) fn stored_items(&self) -> usize {
        self.queue.len()
    }

    /// Every string the frontier retains, summed as the accounting charges
    /// it, and what `kept_bytes` says.
    pub(super) fn stored_bytes(&self) -> (usize, usize) {
        let o = ENTRY_OVERHEAD;
        let mut sum: usize = self.queue.iter().map(|i| i.bytes() + o).sum();
        sum += self.seen.iter().map(|k| k.len() + o).sum::<usize>();
        sum += self.waiting.keys().map(|k| k.len() + o).sum::<usize>();
        sum += self
            .refused
            .iter()
            .map(|(k, w)| k.len() + w.len() + o)
            .sum::<usize>();
        sum += self.shapes.keys().map(|k| k.len() + o).sum::<usize>();
        sum += self.children.iter().map(|k| k.len() + o).sum::<usize>();
        sum += self.child_counts.keys().map(|k| k.len() + o).sum::<usize>();
        (sum, self.kept_bytes)
    }
}
