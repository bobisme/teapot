//! Page states and one-deep exploration.
//!
//! Plan 9.1, 12. [`Explorer::explore`] loads one page through a
//! [`PageDriver`], waits for the network to go quiet (at most
//! [`ExploreConfig::quiet_max`], `[crawl] quiet-max`), records the page's
//! links and client-side routes, then tries each interactive element that is
//! safe to try, once: a click, a typed value, or a form filled with typed
//! dummy values and submitted. After each action it waits quiet again and
//! records what the action caused (requests, route changes, DOM mutations,
//! dialogs), then returns to the state by loading its route again. A route
//! change queues a new state, which is explored the same way (it is reached
//! by loading its address, not by repeating the action). A state reached
//! only by a DOM change (a tab's content) is recorded and not explored:
//! version 1 is one interaction deep from each state.
//!
//! The requests the page makes go through the job's listener and are
//! recorded by the proxy, not here. The [`PageReport`] says what exploration
//! did, bounded, for `crawl status`: states, actions, what was skipped and
//! why, the routes seen, the caps that ended it. No response body is read.
//!
//! ## What a state is
//!
//! A [`StateKey`] is the route plus a hash of the state's interactive
//! elements:
//!
//! - **The route** is the scheme, host and port of the page's location and
//!   its path template (`/app/items/{id}`, from [`teapot_core::shape`]),
//!   plus the template of a client-side hash route (`#/orders/{id}`). The
//!   query and any other fragment are left out. So `/app/items/1` to
//!   `/app/items/50`, `?page=3` and `?sort=new` are one route.
//! - **The hash** is SHA-256 of the sorted, de-duplicated list of the
//!   elements' kinds and selectors. Labels, hrefs, values and the rest of
//!   the DOM are left out: a ticking clock in a label, a rotating CSRF token
//!   in a hidden field, a `<meta>` or a link's query, or a counter of unread
//!   messages would otherwise make every load a new state, and the crawl
//!   would not end. The list is the driver's, already bounded
//!   ([`super::driver::MAX_ELEMENTS`]).
//!
//! An element whose selector itself changes on every render (an id made
//! from a random token) still makes a new state per load; the per-page caps
//! end such a page.
//!
//! The [`Explorer`] keeps the keys it has explored, across pages (at most
//! [`MAX_KNOWN_STATES`]): a page whose state is known is loaded, recorded
//! as [`StateStatus::Known`] and not explored again. That is what makes 50
//! URLs that render one view cost one exploration.
//!
//! ## What is never tried
//!
//! Decided from the element itself, conservatively, before every action
//! and again on the fresh element list just before it (the page could have
//! changed the element since it was planned). Each skip is counted and
//! listed with its [`SkipReason`]:
//!
//! - `destructive-label`: a word or phrase of the [`AvoidList`] in the
//!   label, the href (its path, query and fragment, percent-decoded) or a
//!   form's action. For a form, the labels of all its fields and buttons
//!   count as well. The list and the matcher are the crawl's one
//!   [`teapot_core::crawl::Avoid`] (the frontier's, bn-3n26):
//!   [`teapot_core::crawl::DEFAULT_AVOID`] (logout, sign-out, delete,
//!   remove, cancel, close account, pay, checkout, place order, transfer,
//!   ...); words from `[crawl] avoid` are added to it, never replace it.
//!   Matching is on whole words, case-insensitive: the text is split into
//!   words at every character that is not a letter or digit and at a
//!   lower-to-upper case change (`deleteAccount`, `sign-out`), and an avoid
//!   word matches consecutive words that spell it, so "Orders" does not
//!   match "order" and "Undelete" does not match "delete". The word that
//!   matched is the skip's [`Skipped::rule`].
//! - `post-form`: a form whose method is not GET, unless
//!   [`ExploreConfig::forms`] is [`Forms::All`]; also a field or button
//!   whose form is not in the element list (its method is unknown).
//! - `disabled`, `not-visible`: as the driver reports them.
//! - `out-of-scope`: a link or form action that the caller's [`Scope`]
//!   refuses, or that is not `http`/`https` (a `javascript:` link is a
//!   button and is clicked like one).
//!
//! A `<select>` is never changed (its option values are not known; the
//! driver gives a select without a label its options' text as the label,
//! which still counts for its form's destructive check). A select in a form
//! is submitted with its default.
//!
//! A selector is always [`super::driver::Element::selector`] as the driver
//! gave it, never built from page text.
//!
//! ## Links
//!
//! A link to another document is not clicked: it goes into
//! [`PageReport::routes`] for the frontier, which loads it as a page of its
//! own. A link to a hash route (`#/about`) is queued as a state of this
//! page. A link that stays on this document without a route (`href="#"`,
//! `javascript:`, or no href) is clicked like a button. Routes are only
//! reported when the scope allows them and the avoid list does not match.
//!
//! ## Caps (defaults)
//!
//! | Cap | Default | Ends |
//! |---|---|---|
//! | [`ExploreConfig::quiet_idle`] | 500 ms | (no request in flight this long is quiet) |
//! | [`ExploreConfig::quiet_max`] | 5 s | one wait; the page is then `never-quiet` |
//! | [`ExploreConfig::max_states`] | 16 | states loaded per page |
//! | [`ExploreConfig::max_actions_per_state`] | 25 | actions per state |
//! | [`ExploreConfig::max_actions`] | 100 | actions per page |
//! | [`ExploreConfig::max_time`] | 120 s | the page, by the engine's [`SharedClock`] |
//! | [`Budget`] | the caller's | `--max-actions`, `--max-time` of the whole crawl |
//! | [`MAX_KNOWN_STATES`] | 4,096 | states remembered across pages |
//! | [`MAX_SKIPPED`] | 200 | skipped elements listed per page (all are counted) |
//! | [`MAX_ROUTES`] | 500 | routes listed per page (the rest are counted) |
//! | [`MAX_FIELDS_PER_FORM`] | 32 | fields filled in one form |
//!
//! A page that makes new elements for ever, or whose every click changes
//! the DOM, ends at these caps; [`PageReport::caps`] names each cap that was
//! reached. Time is read only from the [`SharedClock`].
//!
//! ## Order
//!
//! Actions run in the byte order of their selectors (then their kind), not
//! in document order, so the same page gives the same actions in the same
//! order even when it renders its elements in a different order. States run
//! in the order they were found.
//!
//! ## Driver failures
//!
//! An element that cannot be used (not found, not fillable, a script
//! error, a refused navigation) is recorded on its action or state and
//! exploration goes on. A failure of the browser session itself
//! ([`DriverError::Timeout`], `Closed`, `Ended`, `PageGone`, `Write`) ends
//! the page: [`PageReport::failure`] has the text and
//! [`PageReport::browser_lost`] is set, so the caller ends the browser.
//!
//! Owner: bn-1gy3 (M4, notes/m4-layout.md). Used by bn-11yf (the browser
//! crawl), which wires the real scope, `[crawl] quiet-max` and `avoid`, and
//! the crawl's `--max-actions` and `--max-time`.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::fmt::Write as _;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use teapot_core::crawl::Avoid;
use teapot_core::discover::Url;
use teapot_core::html::{Enctype, Field, FieldKind, Form as HtmlForm, FormMethod};
use teapot_core::redact::{RecordedText, RecordedUrl};
use teapot_core::shape::{Input, Shape};

use super::driver::{
    DriverError, Element, ElementKind, FormRequest, PageDriver, RouteLink, Routes,
};
use crate::clock::SharedClock;

/// Default [`ExploreConfig::quiet_idle`].
pub const DEFAULT_QUIET_IDLE: Duration = Duration::from_millis(500);
/// Default [`ExploreConfig::quiet_max`] (`[crawl] quiet-max`).
pub const DEFAULT_QUIET_MAX: Duration = Duration::from_secs(5);
/// Default [`ExploreConfig::max_states`].
pub const DEFAULT_MAX_STATES: usize = 16;
/// Default [`ExploreConfig::max_actions_per_state`].
pub const DEFAULT_MAX_ACTIONS_PER_STATE: usize = 25;
/// Default [`ExploreConfig::max_actions`].
pub const DEFAULT_MAX_ACTIONS: usize = 100;
/// Default [`ExploreConfig::max_time`].
pub const DEFAULT_MAX_TIME: Duration = Duration::from_secs(120);

/// State keys an [`Explorer`] remembers across pages; past it no new state
/// is explored ([`Cap::KnownStates`]).
pub const MAX_KNOWN_STATES: usize = 4096;
/// Skipped elements listed per page; every skip is counted.
pub const MAX_SKIPPED: usize = 200;
/// Routes listed per page; the rest are counted in
/// [`PageReport::routes_dropped`].
pub const MAX_ROUTES: usize = 500;
/// Refused routes kept from one page; more cuts the link evidence.
pub const MAX_PAGE_REFUSALS: usize = 4096;
/// Batches of links read from one page (`MAX_LINKS` each); more cuts the
/// link evidence.
pub const MAX_ROUTE_BATCHES: usize = 64;
/// Fields filled in one form.
pub const MAX_FIELDS_PER_FORM: usize = 32;
/// Characters of a label kept in the report.
pub const MAX_REPORT_LABEL: usize = 80;
/// Characters of a selector or URL kept in the report.
pub const MAX_REPORT_TEXT: usize = 512;
/// Words a caller may add to the avoid list.
pub const MAX_EXTRA_AVOID: usize = 64;

/// Which forms are submitted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Forms {
    /// GET forms only (the default, plan 9.1).
    #[default]
    Get,
    /// Every form (`--forms all`); destructive ones are still skipped.
    All,
}

/// Exploration limits for one page (module doc, "Caps").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExploreConfig {
    /// No request in flight for this long is quiet.
    pub quiet_idle: Duration,
    /// The longest one wait for quiet (`[crawl] quiet-max`).
    pub quiet_max: Duration,
    /// States loaded per page.
    pub max_states: usize,
    /// Actions per state.
    pub max_actions_per_state: usize,
    /// Actions per page.
    pub max_actions: usize,
    /// Time per page.
    pub max_time: Duration,
    /// Which forms are submitted.
    pub forms: Forms,
}

impl Default for ExploreConfig {
    fn default() -> Self {
        Self {
            quiet_idle: DEFAULT_QUIET_IDLE,
            quiet_max: DEFAULT_QUIET_MAX,
            max_states: DEFAULT_MAX_STATES,
            max_actions_per_state: DEFAULT_MAX_ACTIONS_PER_STATE,
            max_actions: DEFAULT_MAX_ACTIONS,
            max_time: DEFAULT_MAX_TIME,
            forms: Forms::Get,
        }
    }
}

/// What the whole crawl has left (`--max-actions`, `--max-time`); the
/// explorer spends from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// Actions left.
    pub actions: u64,
    /// The crawl's end on the engine clock ([`crate::clock::Clock::monotonic`]).
    pub deadline: Option<Duration>,
}

impl Budget {
    /// No crawl-wide limit (the per-page caps still hold).
    #[must_use]
    pub const fn unlimited() -> Self {
        Self {
            actions: u64::MAX,
            deadline: None,
        }
    }
}

/// Whether the crawl may go to a URL; bn-11yf gives the real scope.
pub trait Scope {
    /// True when `url` is in scope.
    fn allows(&self, url: &Url) -> bool;
}

impl<F: Fn(&Url) -> bool> Scope for F {
    fn allows(&self, url: &Url) -> bool {
        self(url)
    }
}

/// The words and phrases that mark an element as destructive.
///
/// It is the crawl's one matcher, [`teapot_core::crawl::Avoid`]: the same
/// list and word rules as the HTTP crawl's frontier (`logout` matches
/// `Log out`, `signOut` and `/user/logout.php`; `delete` does not match
/// `Undelete`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvoidList {
    avoid: Avoid,
}

impl Default for AvoidList {
    fn default() -> Self {
        Self::from_avoid(Avoid::default())
    }
}

impl AvoidList {
    /// The built-in list ([`teapot_core::crawl::DEFAULT_AVOID`]) plus
    /// `extra` (for example `[crawl] avoid`; at most [`MAX_EXTRA_AVOID`]
    /// are read, and a word the matcher cannot use, an empty one, is left
    /// out).
    #[must_use]
    pub fn new(extra: &[String]) -> Self {
        let usable: Vec<&str> = extra
            .iter()
            .map(String::as_str)
            .filter(|w| Avoid::new(&[*w]).is_ok())
            .take(MAX_EXTRA_AVOID)
            .collect();
        Self::from_avoid(Avoid::with_defaults(&usable).unwrap_or_default())
    }

    /// The list the frontier uses (`[crawl] avoid` already added), so both
    /// crawls avoid exactly the same words.
    #[must_use]
    pub const fn from_avoid(avoid: Avoid) -> Self {
        Self { avoid }
    }

    /// The avoid word `text` holds (a label), if any.
    #[must_use]
    pub fn rule(&self, text: &str) -> Option<&str> {
        self.avoid.match_text(text)
    }

    /// True when `text` holds an avoid word.
    #[must_use]
    pub fn matches(&self, text: &str) -> bool {
        self.rule(text).is_some()
    }

    /// The avoid word in the address part of `href` after its authority
    /// (path segments, query names and values, fragment, each
    /// percent-decoded); an address that does not parse is read as text.
    #[must_use]
    pub fn rule_href(&self, href: &str) -> Option<&str> {
        Url::parse(href).map_or_else(
            |_| self.avoid.match_text(href),
            |url| self.avoid.match_url(&url),
        )
    }

    /// The rule a parsed address trips (words and state rules).
    #[must_use]
    pub fn rule_url(&self, url: &Url) -> Option<&str> {
        self.avoid.match_url(url)
    }

    /// The rule a form's pairs trip ([`Avoid::form_pairs_hit`]).
    #[must_use]
    pub fn form_pairs_hit<'a, I>(&self, pairs: I) -> Option<&str>
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        self.avoid.form_pairs_hit(pairs)
    }

    /// The state rule a form field name trips (`setting`).
    #[must_use]
    pub fn match_field(&self, name: &str) -> Option<&'static str> {
        self.avoid.match_field(name)
    }

    /// True when `href` holds an avoid word ([`AvoidList::rule_href`]).
    #[must_use]
    pub fn matches_href(&self, href: &str) -> bool {
        self.rule_href(href).is_some()
    }

    /// True when the state rules are on (a `GET` form with a password field
    /// is skipped like a destructive one; the report has no word for it).
    #[must_use]
    pub const fn state_rules(&self) -> bool {
        self.avoid.state_rules()
    }

    /// The rule an element's own text trips: an avoid word in everything it
    /// carries (`label_full`, else the label), or `label-too-long` when that
    /// text was cut on the way (a cap), or `url-too-long` when its address
    /// or form action was. A text that cannot be read in full is not clean.
    #[must_use]
    pub fn label_rule(&self, element: &Element) -> Option<&str> {
        if self.avoid.is_empty() {
            return None;
        }
        let text = element.label_full.as_deref().unwrap_or(&element.label);
        Self::or_cut(
            self.avoid.match_text(text),
            element.label_cut,
            element.label_unresolved,
        )
    }

    /// A word the matcher found stands; otherwise a text the driver cut is
    /// `label-too-long` (also when the matcher itself could not read it all)
    /// and a label reference that names nothing is `label-unresolved`.
    fn or_cut(hit: Option<&str>, cut: bool, unresolved: bool) -> Option<&str> {
        match hit {
            Some("url-too-long" | "url-too-complex") | None if cut => Some("label-too-long"),
            None if unresolved => Some("label-unresolved"),
            other => other,
        }
    }

    /// [`AvoidList::label_rule`] for a route link.
    #[must_use]
    pub fn link_label_rule(&self, link: &RouteLink) -> Option<&str> {
        if self.avoid.is_empty() {
            return None;
        }
        let text = link.label_full.as_deref().unwrap_or(&link.label);
        Self::or_cut(
            self.avoid.match_text(text),
            link.label_cut,
            link.label_unresolved,
        )
        .or_else(|| link.href_cut.then_some("url-too-long"))
    }

    /// `url-too-long` for an element whose address or action was cut.
    fn address_cut(&self, element: &Element) -> Option<&'static str> {
        (!self.avoid.is_empty() && (element.href_cut || element.action_cut))
            .then_some("url-too-long")
    }

    /// The avoid word that marks `element` as destructive: its text, its
    /// href, or (a form) its action.
    #[must_use]
    pub fn element_rule(&self, element: &Element) -> Option<String> {
        self.label_rule(element)
            .or_else(|| element.href.as_deref().and_then(|h| self.rule_href(h)))
            .or_else(|| element.action.as_deref().and_then(|a| self.rule_href(a)))
            .or_else(|| self.address_cut(element))
            .map(str::to_owned)
    }
}

/// The first `max` characters of `s`.
fn clip(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// A label as the report keeps it (bn-2sga): recorded from the whole text
/// the matcher reads (`label_full`, else the label it equals), then cut to
/// [`MAX_REPORT_LABEL`] characters; withheld when even that was cut.
fn shown_label(label: &str, full: Option<&str>, cut: bool) -> RecordedText {
    RecordedText::record_whole(full.unwrap_or(label), !cut, usize::MAX).cut_chars(MAX_REPORT_LABEL)
}

/// A selector as the report keeps it: recorded whole, then cut.
fn shown_selector(selector: &str) -> RecordedText {
    RecordedText::record_selector(selector).cut_chars(MAX_REPORT_TEXT)
}

/// A driver's or the explorer's message as the report keeps it: recorded
/// whole, then cut.
fn shown_note(text: &str) -> RecordedText {
    RecordedText::record(text).cut_chars(MAX_REPORT_TEXT)
}

/// A state: route plus element hash (module doc, "What a state is").
///
/// Identity only, never shown or kept as evidence (bn-2sga): its route is
/// raw (a location that does not parse is kept as it came, cut), so it is
/// not serialised; a state's shown address is [`StateReport::url`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StateKey {
    /// `http://h:80/app/items/{id}#/orders/{id}`.
    pub route: String,
    /// Hex SHA-256 (first 16 bytes) of the sorted kinds and selectors.
    pub elements: String,
}

impl StateKey {
    /// The key of a page at `location` with these elements.
    #[must_use]
    pub fn of(location: &str, elements: &[Element]) -> Self {
        let mut list: Vec<(ElementKind, &str)> = elements
            .iter()
            .map(|e| (e.kind, e.selector.as_str()))
            .collect();
        list.sort_unstable();
        list.dedup();
        let mut hash = Sha256::new();
        for (kind, selector) in list {
            hash.update(kind_name(kind).as_bytes());
            hash.update([0]);
            hash.update(selector.as_bytes());
            hash.update([0]);
        }
        let mut hex = String::with_capacity(32);
        for byte in hash.finalize().iter().take(16) {
            let _ = write!(hex, "{byte:02x}");
        }
        Self {
            route: route_key(location),
            elements: hex,
        }
    }
}

const fn kind_name(kind: ElementKind) -> &'static str {
    match kind {
        ElementKind::Button => "button",
        ElementKind::Link => "link",
        ElementKind::Tab => "tab",
        ElementKind::MenuItem => "menuitem",
        ElementKind::Input => "input",
        ElementKind::Select => "select",
        ElementKind::TextArea => "textarea",
        ElementKind::Form => "form",
    }
}

/// The path template of `path` (no query).
fn template(scheme: &str, host: &str, port: u16, path: &str) -> String {
    Shape::of(&Input::new(b"GET", scheme, host, port, path.as_bytes()))
        .template()
        .to_owned()
}

/// A hash route's path (`#/a`, `#!/a`), if the fragment is one.
fn hash_route(fragment: &str) -> Option<&str> {
    let path = fragment.strip_prefix('!').unwrap_or(fragment);
    path.starts_with('/').then_some(path)
}

/// The route part of a [`StateKey`]: raw, for identity only (never shown).
fn route_key(location: &str) -> String {
    let Ok(url) = Url::parse(location) else {
        return clip(location, MAX_REPORT_TEXT);
    };
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return clip(location, MAX_REPORT_TEXT);
    };
    let mut route = format!(
        "{}://{host}:{port}{}",
        url.scheme(),
        template(url.scheme(), host, port, url.path())
    );
    if let Some(path) = url.fragment().and_then(hash_route) {
        route.push('#');
        route.push_str(&template(url.scheme(), host, port, path));
    }
    clip(&route, MAX_REPORT_TEXT)
}

/// The selector of a refused route (bn-1nc4): `route <address>`, the
/// address recorded whole and then cut to fit [`MAX_REPORT_TEXT`] bytes.
/// An address that is not a whole URL, or that the driver cut
/// (`href_cut`, bn-2sga), is withheld: what is left of a cut one cannot be
/// recorded.
fn route_selector(href: &str, href_cut: bool) -> RecordedText {
    let prefix = teapot_api::commands::crawl::ROUTE_SELECTOR;
    let address = if href_cut || Url::parse(href).is_err() {
        teapot_core::redact::WITHHELD_CUT.to_owned()
    } else {
        RecordedUrl::record_cut(href, MAX_REPORT_TEXT - prefix.len()).into_string()
    };
    // The prefix and a recorded address (or a placeholder) record to
    // themselves.
    RecordedText::record(&format!("{prefix}{address}"))
}

/// The rule recorded for a control whose form cannot be represented.
const UNRESOLVED_OWNER: &str = "unresolved-form-owner";

/// Why an element was not tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SkipReason {
    /// The avoid list matched its label, href or form action.
    DestructiveLabel,
    /// A form that is not GET (or whose method is unknown).
    PostForm,
    /// Disabled.
    Disabled,
    /// Not visible.
    NotVisible,
    /// The scope refused its address, or it is not http(s).
    OutOfScope,
}

/// Skips by reason.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkipCounts {
    /// `destructive-label`.
    pub destructive_label: u64,
    /// `post-form`.
    pub post_form: u64,
    /// `disabled`.
    pub disabled: u64,
    /// `not-visible`.
    pub not_visible: u64,
    /// `out-of-scope`.
    pub out_of_scope: u64,
}

impl SkipCounts {
    const fn add(&mut self, reason: SkipReason) {
        let n = match reason {
            SkipReason::DestructiveLabel => &mut self.destructive_label,
            SkipReason::PostForm => &mut self.post_form,
            SkipReason::Disabled => &mut self.disabled,
            SkipReason::NotVisible => &mut self.not_visible,
            SkipReason::OutOfScope => &mut self.out_of_scope,
        };
        *n = n.saturating_add(1);
    }

    /// All skips.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.destructive_label
            .saturating_add(self.post_form)
            .saturating_add(self.disabled)
            .saturating_add(self.not_visible)
            .saturating_add(self.out_of_scope)
    }
}

/// One element not tried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skipped {
    /// The state's index in [`PageReport::states`].
    pub state: usize,
    /// The selector, recorded whole, then cut (bn-2sga).
    pub selector: RecordedText,
    /// What it is.
    pub kind: ElementKind,
    /// Its label, recorded whole, then cut; withheld when the driver got
    /// it cut (bn-2sga).
    pub label: RecordedText,
    /// Why.
    pub reason: SkipReason,
    /// For `destructive-label`: the avoid word that matched (`logout`,
    /// `delete`, ...).
    pub rule: Option<String>,
}

/// What an action did to the element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActionKind {
    /// Clicked it.
    Click,
    /// Typed a dummy value into it.
    Fill,
    /// Filled its fields with dummy values and submitted it.
    Submit,
}

/// One action and what it caused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionReport {
    /// The state's index in [`PageReport::states`].
    pub state: usize,
    /// What was done.
    pub kind: ActionKind,
    /// The element's selector, recorded whole, then cut (bn-2sga).
    pub selector: RecordedText,
    /// What the element is.
    pub element: ElementKind,
    /// Its label, recorded whole, then cut (bn-2sga).
    pub label: RecordedText,
    /// Fields filled (a submit).
    pub fields: usize,
    /// Requests the page started after it.
    pub requests: u64,
    /// Route changes after it.
    pub route_changes: u64,
    /// DOM mutation records after it.
    pub dom_mutations: u64,
    /// Dialogs dismissed after it.
    pub dialogs: u64,
    /// The network went quiet within `quiet-max` after it.
    pub quiet: bool,
    /// The [`StateStatus::Deeper`] state it led to by a DOM change. A state
    /// reached by a route change names this action in its
    /// [`StateReport::from_action`] instead (it is queued, loaded later).
    pub new_state: Option<usize>,
    /// The driver could not do it: recorded whole, then cut (bn-2sga).
    pub error: Option<RecordedText>,
}

/// What became of a state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StateStatus {
    /// Its elements were tried.
    Explored,
    /// Explored before (this page or an earlier one).
    Known,
    /// Reached by a DOM change only: one deep, not explored.
    Deeper,
    /// The navigation failed.
    NotLoaded,
    /// Found after a cap was reached: not explored.
    OverCap,
}

/// One state of the page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateReport {
    /// Its key (empty when not loaded): identity, never shown (bn-2sga).
    #[serde(skip)]
    pub key: Option<StateKey>,
    /// The address it was loaded from, recorded whole, then cut (bn-1nc4).
    pub url: RecordedUrl,
    /// Its interactive elements.
    pub elements: usize,
    /// The driver left some elements out.
    pub elements_truncated: bool,
    /// The action that found it.
    pub from_action: Option<usize>,
    /// What became of it.
    pub status: StateStatus,
    /// Why it stopped early (a reload failed or landed elsewhere):
    /// recorded whole, then cut (bn-2sga).
    pub note: Option<RecordedText>,
}

/// A cap that ended part of the exploration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Cap {
    /// [`ExploreConfig::max_states`].
    States,
    /// [`ExploreConfig::max_actions_per_state`].
    StateActions,
    /// [`ExploreConfig::max_actions`].
    Actions,
    /// [`ExploreConfig::max_time`].
    Time,
    /// [`Budget::actions`].
    CrawlActions,
    /// [`Budget::deadline`].
    CrawlTime,
    /// [`MAX_KNOWN_STATES`].
    KnownStates,
}

/// What exploring one page did; bounded, for `crawl status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageReport {
    /// The page asked for, recorded whole, then cut (bn-1nc4).
    pub url: RecordedUrl,
    /// The states loaded or found, in order found.
    pub states: Vec<StateReport>,
    /// The actions, in order.
    pub actions: Vec<ActionReport>,
    /// Elements not tried (the first [`MAX_SKIPPED`]).
    pub skipped: Vec<Skipped>,
    /// Every skip, by reason.
    pub skipped_counts: SkipCounts,
    /// In-scope, non-destructive routes seen (links and route changes),
    /// each once, for the frontier (the first [`MAX_ROUTES`]). Raw: what
    /// the frontier is sent, never shown (bn-2sga).
    #[serde(skip)]
    pub routes: Vec<String>,
    /// Destinations (without their fragment) and the rule that refused them
    /// on this page, for the frontier's crawl-wide refused set: any
    /// occurrence refused refuses the destination everywhere. Raw, for the
    /// frontier's judgement, never shown (bn-2sga).
    #[serde(skip)]
    pub refused_routes: Vec<(String, String)>,
    /// Addresses (without fragment) of the elements skipped for a
    /// destructive label, so a refused route they already explain is not
    /// listed twice.
    #[serde(skip)]
    skipped_hrefs: BTreeSet<String>,
    /// Routes refused for their label, listed at the end of the page
    /// (`state`, address, shown selector, shown label, rule).
    #[serde(skip)]
    pending_routes: Vec<(usize, String, RecordedText, RecordedText, String)>,
    /// A cap cut the reading of the page's links: not all were judged, so
    /// the crawl must stop (`link-evidence-incomplete`).
    pub link_evidence_incomplete: bool,
    /// Routes past [`MAX_ROUTES`].
    pub routes_dropped: u64,
    /// Route changes seen after actions.
    pub route_changes: u64,
    /// Requests the page started while loading states.
    pub load_requests: u64,
    /// The caps reached.
    pub caps: BTreeSet<Cap>,
    /// A wait ended at `quiet-max` with requests still in flight.
    pub never_quiet: bool,
    /// The browser session failed and exploration stopped: recorded whole,
    /// then cut (bn-2sga).
    pub failure: Option<RecordedText>,
    /// The failure means the browser is gone: the caller ends it.
    pub browser_lost: bool,
    /// Time spent, by the engine clock, in milliseconds.
    pub elapsed_ms: u64,
}

impl PageReport {
    /// The page itself did not load (bn-3v94): its first state's
    /// navigation failed, so nothing of it was explored.
    #[must_use]
    pub fn not_loaded(&self) -> bool {
        self.states
            .first()
            .is_some_and(|s| s.status == StateStatus::NotLoaded)
    }

    fn new(url: &str) -> Self {
        Self {
            url: RecordedUrl::record_cut(url, MAX_REPORT_TEXT),
            states: Vec::new(),
            actions: Vec::new(),
            skipped: Vec::new(),
            skipped_counts: SkipCounts::default(),
            routes: Vec::new(),
            refused_routes: Vec::new(),
            link_evidence_incomplete: false,
            skipped_hrefs: BTreeSet::new(),
            pending_routes: Vec::new(),
            routes_dropped: 0,
            route_changes: 0,
            load_requests: 0,
            caps: BTreeSet::new(),
            never_quiet: false,
            failure: None,
            browser_lost: false,
            elapsed_ms: 0,
        }
    }

    fn skip(&mut self, state: usize, element: &Element, reason: SkipReason, rule: Option<String>) {
        self.skipped_counts.add(reason);
        if reason == SkipReason::DestructiveLabel
            && let Some(href) = &element.href
        {
            self.skipped_hrefs
                .insert(href.split('#').next().unwrap_or_default().to_owned());
        }
        if self.skipped.len() < MAX_SKIPPED {
            let rule = (reason == SkipReason::DestructiveLabel)
                .then_some(rule)
                .flatten();
            self.skipped.push(Skipped {
                state,
                selector: shown_selector(&element.selector),
                kind: element.kind,
                label: shown_label(
                    &element.label,
                    element.label_full.as_deref(),
                    element.label_cut,
                ),
                reason,
                rule,
            });
        }
    }

    /// A route link refused for its label, listed with the avoided
    /// elements (an `<area>` or a repeat is not an element of its own).
    fn skip_route(&mut self, state: usize, link: &RouteLink, rule: &str) {
        self.pending_routes.push((
            state,
            link.href.clone(),
            route_selector(&link.href, link.href_cut),
            shown_label(&link.label, link.label_full.as_deref(), link.label_cut),
            rule.to_owned(),
        ));
    }

    /// Lists the refused routes no skipped element already explains, after
    /// the page's elements were judged.
    fn flush_routes(&mut self) {
        for (state, href, selector, label, rule) in std::mem::take(&mut self.pending_routes) {
            if self
                .skipped_hrefs
                .contains(href.split('#').next().unwrap_or_default())
            {
                continue;
            }
            self.skipped_counts.add(SkipReason::DestructiveLabel);
            if self.skipped.len() < MAX_SKIPPED {
                self.skipped.push(Skipped {
                    state,
                    selector,
                    kind: ElementKind::Link,
                    label,
                    reason: SkipReason::DestructiveLabel,
                    rule: Some(rule),
                });
            }
        }
    }

    fn refuse_route(&mut self, url: &Url, rule: &str) {
        if self.refused_routes.len() < MAX_ROUTES {
            self.refused_routes
                .push((url.as_str().to_owned(), rule.to_owned()));
        }
    }

    fn route(&mut self, url: &Url) {
        let text = clip(url.as_str(), MAX_REPORT_TEXT);
        if self.routes.contains(&text) {
            return;
        }
        if self.routes.len() < MAX_ROUTES {
            self.routes.push(text);
        } else {
            self.routes_dropped = self.routes_dropped.saturating_add(1);
        }
    }

    fn new_state(&mut self, url: &str, from_action: Option<usize>, status: StateStatus) -> usize {
        self.states.push(StateReport {
            key: None,
            url: RecordedUrl::record_cut(url, MAX_REPORT_TEXT),
            elements: 0,
            elements_truncated: false,
            from_action,
            status,
            note: None,
        });
        self.states.len() - 1
    }
}

/// A failure of the browser session itself (module doc, "Driver
/// failures").
const fn is_fatal(error: &DriverError) -> bool {
    matches!(
        error,
        DriverError::Timeout { .. }
            | DriverError::Closed
            | DriverError::Ended
            | DriverError::PageGone(_)
            | DriverError::Write(_)
    )
}

/// The outer error is fatal; the inner one is recorded and exploration goes
/// on.
fn soft<T>(result: Result<T, DriverError>) -> Result<Result<T, DriverError>, DriverError> {
    match result {
        Err(e) if is_fatal(&e) => Err(e),
        other => Ok(other),
    }
}

/// An action decided on.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Planned {
    kind: ActionKind,
    element: Element,
    /// A submit's fields and their values, or a fill's value.
    fields: Vec<(String, String)>,
}

/// The form control type of a browser element (the HTML type names, as
/// `teapot_core::html` reads them; an unknown type is text).
fn field_kind(element: &Element) -> FieldKind {
    if element.kind == ElementKind::TextArea {
        return FieldKind::Textarea;
    }
    match input_type(element).as_str() {
        "search" => FieldKind::Search,
        "email" => FieldKind::Email,
        "url" => FieldKind::Url,
        "tel" => FieldKind::Tel,
        "password" => FieldKind::Password,
        "number" => FieldKind::Number,
        "range" => FieldKind::Range,
        "date" => FieldKind::Date,
        "time" => FieldKind::Time,
        "datetime-local" => FieldKind::DateTimeLocal,
        "month" => FieldKind::Month,
        "week" => FieldKind::Week,
        "color" => FieldKind::Color,
        "checkbox" => FieldKind::Checkbox,
        "radio" => FieldKind::Radio,
        _ => FieldKind::Text,
    }
}

/// The typed dummy values for `elements` (fillable fields), from the one
/// place they are defined: [`HtmlForm::dummy_plan`]. Each field is named by
/// its position, so the plan maps back to the element's selector; the DOM
/// value is not known here, so every value is the dummy (a checkbox or
/// radio gets `on`, and is clicked by the driver's fill).
fn dummy_values(elements: &[&Element]) -> Vec<(String, String)> {
    let fields = elements
        .iter()
        .enumerate()
        .map(|(at, element)| {
            let kind = field_kind(element);
            Field {
                kind,
                name: at.to_string(),
                value: if matches!(kind, FieldKind::Checkbox | FieldKind::Radio) {
                    "on".to_owned()
                } else {
                    String::new()
                },
                hidden: false,
                required: false,
                disabled: false,
                checked: false,
                multiple: false,
                min: None,
                max: None,
                max_length: None,
                options: Vec::new(),
                options_truncated: false,
                label: String::new(),
                label_cut: false,
                label_unresolved: false,
            }
        })
        .collect();
    let form = HtmlForm {
        action: None,
        method: FormMethod::Get,
        enctype: Enctype::UrlEncoded,
        id: None,
        name: None,
        fields,
        fields_truncated: false,
    };
    form.dummy_plan()
        .into_iter()
        .filter_map(|planned| {
            let at: usize = planned.name.parse().ok()?;
            Some((elements.get(at)?.selector.clone(), planned.value))
        })
        .collect()
}

fn input_type(element: &Element) -> String {
    element
        .input_type
        .as_deref()
        .unwrap_or("text")
        .to_ascii_lowercase()
}

/// An input that acts as a button.
fn is_button_input(element: &Element) -> bool {
    element.kind == ElementKind::Input
        && matches!(
            input_type(element).as_str(),
            "submit" | "button" | "image" | "reset"
        )
}

/// A field a form submit fills.
fn is_fillable(element: &Element) -> bool {
    match element.kind {
        ElementKind::TextArea => true,
        ElementKind::Input => !is_button_input(element) && input_type(element) != "file",
        _ => false,
    }
}

/// How a link is handled.
enum LinkUse {
    /// Clicked like a button (`#`, `javascript:`, no href).
    Click,
    /// Not clicked: a route (another document or a hash route).
    Route,
    /// Skipped.
    Skip(SkipReason),
}

/// One state's elements, decided.
struct Plan {
    actions: Vec<Planned>,
    /// Each skipped element, why, and (destructive) the rule that matched.
    skipped: Vec<(Element, SkipReason, Option<String>)>,
}

/// Decides what to do with each element (module doc, "What is never
/// tried", "Links").
struct Planner<'a> {
    avoid: &'a AvoidList,
    forms: Forms,
    scope: &'a dyn Scope,
    location: Option<Url>,
}

impl Planner<'_> {
    const fn usable(element: &Element) -> Option<SkipReason> {
        if element.disabled {
            Some(SkipReason::Disabled)
        } else if element.visible {
            None
        } else {
            Some(SkipReason::NotVisible)
        }
    }

    fn address(&self, href: &str) -> Result<Url, SkipReason> {
        let url = Url::parse(href).map_err(|_| SkipReason::OutOfScope)?;
        if !matches!(url.scheme(), "http" | "https") || !self.scope.allows(&url) {
            return Err(SkipReason::OutOfScope);
        }
        Ok(url)
    }

    fn link(&self, element: &Element) -> LinkUse {
        if self.avoid.label_rule(element).is_some() || self.avoid.address_cut(element).is_some() {
            return LinkUse::Skip(SkipReason::DestructiveLabel);
        }
        let Some(href) = element.href.as_deref() else {
            return Self::usable(element).map_or(LinkUse::Click, LinkUse::Skip);
        };
        if self.avoid.matches_href(href) {
            return LinkUse::Skip(SkipReason::DestructiveLabel);
        }
        let trimmed = href.trim_start();
        if trimmed
            .get(..11)
            .is_some_and(|s| s.eq_ignore_ascii_case("javascript:"))
        {
            return Self::usable(element).map_or(LinkUse::Click, LinkUse::Skip);
        }
        let url = match self.address(href) {
            Ok(url) => url,
            Err(reason) => return LinkUse::Skip(reason),
        };
        let same_document = self.location.as_ref().is_some_and(|here| {
            let (mut a, mut b) = (here.clone(), url.clone());
            a.set_fragment(None);
            b.set_fragment(None);
            a == b
        });
        let routed = url.fragment().and_then(hash_route).is_some();
        if same_document && !routed {
            Self::usable(element).map_or(LinkUse::Click, LinkUse::Skip)
        } else {
            LinkUse::Route
        }
    }

    /// The rule that makes `form` destructive, if any: the HTTP crawl's
    /// rules on the request a submit would send (module doc, "What is
    /// never tried"). Raw control names count, hidden ones too.
    fn form_rule(&self, form: &Element, members: &[&Element]) -> Option<String> {
        let get = form
            .method
            .as_deref()
            .is_none_or(|m| m.trim().eq_ignore_ascii_case("get"));
        let rule = self
            .avoid
            .label_rule(form)
            .or_else(|| form.action.as_deref().and_then(|a| self.avoid.rule_href(a)))
            .or_else(|| self.avoid.address_cut(form))
            .or_else(|| members.iter().find_map(|m| self.avoid.label_rule(m)))
            .or_else(|| {
                members.iter().find_map(|m| {
                    m.form_action
                        .as_deref()
                        .and_then(|a| self.avoid.rule_href(a))
                })
            })
            .map(str::to_owned);
        if rule.is_some() || !self.avoid.state_rules() {
            return rule;
        }
        if form.controls_truncated {
            return Some("form-too-large".to_owned());
        }
        if let Some(rule) = form
            .controls
            .iter()
            .find_map(|c| self.avoid.match_field(&c.name))
        {
            return Some(rule.to_owned());
        }
        if get {
            if form.controls.iter().any(|c| c.r#type == "password")
                || members.iter().any(|m| input_type(m) == "password")
            {
                return Some("password-form".to_owned());
            }
            // The URL a submit would load: the action with the controls as
            // its query.
            let base = form.action.as_deref().and_then(|a| Url::parse(a).ok());
            if let Some(mut url) = base {
                url.query_pairs_mut().clear().extend_pairs(
                    form.controls
                        .iter()
                        .filter(|c| c.sent)
                        .map(|c| (&c.name, &c.value)),
                );
                return self.avoid.rule_url(&url).map(str::to_owned);
            }
        }
        None
    }

    /// The avoid rule behind a skip of `element` (`all`: its page's
    /// elements).
    fn rule_of(&self, element: &Element, all: &[Element]) -> Option<String> {
        if element.kind == ElementKind::Form {
            let members: Vec<&Element> = all
                .iter()
                .filter(|m| m.form.as_deref() == Some(element.selector.as_str()))
                .collect();
            return self.form_rule(element, &members);
        }
        if Self::owner_lost(element, all) || element.form_unresolved {
            return Some(UNRESOLVED_OWNER.to_owned());
        }
        if let Some(rule) = element
            .form_action
            .as_deref()
            .and_then(|a| self.avoid.rule_href(a))
        {
            return Some(rule.to_owned());
        }
        self.avoid.element_rule(element)
    }

    /// A control that can submit a form this crawl cannot represent (its
    /// selector was none, over the cap, or the form was dropped by a cap):
    /// the live form cannot be vetted.
    fn owner_lost(element: &Element, all: &[Element]) -> bool {
        let submits = element.kind == ElementKind::Button
            || (element.kind == ElementKind::Input
                && matches!(element.input_type.as_deref(), Some("submit" | "image")));
        submits
            && (element.form_unresolved
                || element.form.as_deref().is_some_and(|owner| {
                    !all.iter()
                        .any(|f| f.kind == ElementKind::Form && f.selector == owner)
                }))
    }

    fn form(&self, form: &Element, members: &[&Element]) -> Result<Planned, SkipReason> {
        if self.form_rule(form, members).is_some() {
            return Err(SkipReason::DestructiveLabel);
        }
        let get = form
            .method
            .as_deref()
            .is_none_or(|m| m.trim().eq_ignore_ascii_case("get"));
        if !get && self.forms == Forms::Get {
            return Err(SkipReason::PostForm);
        }
        if let Some(reason) = Self::usable(form) {
            return Err(reason);
        }
        if let Some(action) = form.action.as_deref() {
            self.address(action)?;
        }
        let fillable: Vec<&Element> = members
            .iter()
            .copied()
            .filter(|m| is_fillable(m) && m.visible && !m.disabled)
            .take(MAX_FIELDS_PER_FORM)
            .collect();
        let fields = dummy_values(&fillable);
        Ok(Planned {
            kind: ActionKind::Submit,
            element: form.clone(),
            fields,
        })
    }

    fn single(&self, element: &Element) -> Result<Option<Planned>, SkipReason> {
        let (kind, fields) = match element.kind {
            ElementKind::Link => match self.link(element) {
                LinkUse::Click => (ActionKind::Click, Vec::new()),
                LinkUse::Route => return Ok(None),
                LinkUse::Skip(reason) => return Err(reason),
            },
            ElementKind::Button | ElementKind::Tab | ElementKind::MenuItem => {
                (ActionKind::Click, Vec::new())
            }
            ElementKind::Input if is_button_input(element) => (ActionKind::Click, Vec::new()),
            ElementKind::Input | ElementKind::TextArea if is_fillable(element) => {
                (ActionKind::Fill, dummy_values(&[element]))
            }
            _ => return Ok(None),
        };
        if self.avoid.label_rule(element).is_some() || self.avoid.address_cut(element).is_some() {
            return Err(SkipReason::DestructiveLabel);
        }
        if element.form_unresolved
            || element
                .form_action
                .as_deref()
                .is_some_and(|a| self.avoid.rule_href(a).is_some())
        {
            return Err(SkipReason::DestructiveLabel);
        }
        if element
            .form_method
            .as_deref()
            .is_some_and(|m| !m.trim().eq_ignore_ascii_case("get"))
        {
            return Err(SkipReason::PostForm);
        }
        if let Some(reason) = Self::usable(element) {
            return Err(reason);
        }
        Ok(Some(Planned {
            kind,
            element: element.clone(),
            fields,
        }))
    }

    /// One element: an action, nothing, or a skip.
    fn decide(&self, element: &Element, all: &[Element]) -> Result<Option<Planned>, SkipReason> {
        if element.kind == ElementKind::Form {
            let members: Vec<&Element> = all
                .iter()
                .filter(|m| m.form.as_deref() == Some(element.selector.as_str()))
                .collect();
            return self.form(element, &members).map(Some);
        }
        if Self::owner_lost(element, all) {
            return Err(SkipReason::DestructiveLabel);
        }
        if let Some(owner) = element.form.as_deref() {
            let known = all
                .iter()
                .any(|f| f.kind == ElementKind::Form && f.selector == owner);
            // A known form decides for its members; an unknown one is
            // treated as not GET.
            return if known {
                Ok(None)
            } else if self.forms == Forms::All {
                self.single(element)
            } else {
                Err(SkipReason::PostForm)
            };
        }
        self.single(element)
    }

    fn plan(&self, elements: &[Element]) -> Plan {
        let mut actions = Vec::new();
        let mut skipped = Vec::new();
        for element in elements {
            if element.kind == ElementKind::Select && element.form.is_none() {
                continue;
            }
            match self.decide(element, elements) {
                Ok(Some(planned)) => actions.push(planned),
                Ok(None) => {}
                Err(reason) => {
                    let rule = self.rule_of(element, elements);
                    skipped.push((element.clone(), reason, rule));
                }
            }
        }
        actions.sort_by(|a, b| {
            (a.element.selector.as_str(), a.kind).cmp(&(b.element.selector.as_str(), b.kind))
        });
        actions.dedup_by(|a, b| a.element.selector == b.element.selector && a.kind == b.kind);
        Plan { actions, skipped }
    }
}

/// A loaded state.
struct Loaded {
    location: String,
    /// The neutral routes kept (the first [`MAX_ROUTES`]).
    links: Vec<RouteLink>,
    /// Every route refused for its label or address, with the rule: all of
    /// the page's links are judged, only the refusals are kept past
    /// [`MAX_ROUTES`] (up to [`MAX_PAGE_REFUSALS`]).
    refused: Vec<(RouteLink, String)>,
    /// A cap cut the reading of the links: what the page links to is not
    /// all judged (module doc, "Link evidence").
    link_evidence_incomplete: bool,
    elements: Vec<Element>,
    truncated: bool,
}

/// The links of a page, judged ([`Explorer::read_routes`]).
struct RouteRead {
    routes: Routes,
    refused: Vec<(RouteLink, String)>,
    incomplete: bool,
}

/// What ended a loop early.
enum Stop {
    /// A cap; the page ends.
    Page(Cap),
    /// A cap; this state ends.
    State(Cap),
}

/// Explores pages one at a time, remembering the states it explored.
#[derive(Debug)]
pub struct Explorer {
    config: ExploreConfig,
    avoid: AvoidList,
    clock: SharedClock,
    known: HashSet<StateKey>,
    /// Where an approved `POST` is recorded for the wire (`--forms all`).
    boundary: Option<std::sync::Arc<crate::jobs::StateBoundary>>,
}

/// One page's run.
struct Run<'a> {
    report: PageReport,
    scope: &'a dyn Scope,
    budget: &'a mut Budget,
    page_deadline: Duration,
    page_actions: usize,
    queue: VecDeque<(String, Option<usize>)>,
    queued: HashSet<String>,
}

impl Explorer {
    /// An explorer with these limits and avoid list, timed by `clock`.
    #[must_use]
    pub fn new(config: ExploreConfig, avoid: AvoidList, clock: SharedClock) -> Self {
        Self {
            config,
            avoid,
            clock,
            known: HashSet::new(),
            boundary: None,
        }
    }

    /// Records each `POST` form this explorer submits as an approval on
    /// `boundary`: under `--forms all` the wire lets through only such a
    /// request, once, exactly as approved (`jobs::boundary`).
    #[must_use]
    pub fn with_boundary(mut self, boundary: std::sync::Arc<crate::jobs::StateBoundary>) -> Self {
        self.boundary = Some(boundary);
        self
    }

    /// States explored so far (across pages).
    #[must_use]
    pub fn known_states(&self) -> usize {
        self.known.len()
    }

    /// Explores the page at `url` and the states its actions lead to
    /// (module doc). Never fails: a browser failure is in
    /// [`PageReport::failure`].
    pub fn explore<D: PageDriver + ?Sized>(
        &mut self,
        driver: &mut D,
        url: &str,
        scope: &dyn Scope,
        budget: &mut Budget,
    ) -> PageReport {
        let start = self.clock.monotonic();
        let mut run = Run {
            report: PageReport::new(url),
            scope,
            budget,
            page_deadline: start.saturating_add(self.config.max_time),
            page_actions: 0,
            queue: VecDeque::new(),
            queued: HashSet::new(),
        };
        run.queued.insert(route_key(url));
        run.queue.push_back((url.to_owned(), None));
        if let Err(e) = self.states(driver, &mut run) {
            run.report.failure = Some(shown_note(&e.to_string()));
            run.report.browser_lost = true;
        }
        let spent = self.clock.monotonic().saturating_sub(start);
        run.report.elapsed_ms = u64::try_from(spent.as_millis()).unwrap_or(u64::MAX);
        run.report.flush_routes();
        run.report
    }

    /// The time cap that has passed, if any.
    fn out_of_time(&self, run: &Run<'_>) -> Option<Cap> {
        let now = self.clock.monotonic();
        if run.budget.deadline.is_some_and(|d| now >= d) {
            Some(Cap::CrawlTime)
        } else if now >= run.page_deadline {
            Some(Cap::Time)
        } else {
            None
        }
    }

    /// The longest wait allowed now.
    fn wait_max(&self, run: &Run<'_>) -> Duration {
        let end = run
            .budget
            .deadline
            .map_or(run.page_deadline, |d| d.min(run.page_deadline));
        end.saturating_sub(self.clock.monotonic())
            .min(self.config.quiet_max)
    }

    fn quiet<D: PageDriver + ?Sized>(
        &self,
        driver: &mut D,
        run: &mut Run<'_>,
    ) -> Result<bool, DriverError> {
        let max = self.wait_max(run);
        let quiet = soft(driver.wait_quiet(self.config.quiet_idle, max))?;
        let quiet = quiet.is_ok_and(|q| q.quiet);
        if !quiet {
            run.report.never_quiet = true;
        }
        Ok(quiet)
    }

    /// Reads every link of the page in batches. Each is judged here; the
    /// neutral ones are kept up to [`MAX_ROUTES`] and the refused ones up to
    /// [`MAX_PAGE_REFUSALS`] (a cap limits what is kept, never what is
    /// judged). `true`: a cap cut the reading itself, so the page's link
    /// evidence is incomplete.
    fn read_routes<D: PageDriver + ?Sized>(
        &self,
        driver: &mut D,
    ) -> Result<RouteRead, DriverError> {
        let mut read = self.read_batches(driver, false)?;
        // The page's forms are destinations too: each is judged on its
        // address and all that it and its controls say.
        let forms = self.read_batches(driver, true)?;
        read.incomplete |= forms.incomplete;
        for pair in forms.refused {
            if read.refused.len() < MAX_PAGE_REFUSALS {
                read.refused.push(pair);
            } else {
                read.incomplete = true;
            }
        }
        // A destination refused in any batch is refused whole: a neutral
        // occurrence of it in an earlier batch is dropped too.
        let refused: HashSet<String> = read
            .refused
            .iter()
            .map(|(link, _)| route_key(&link.href))
            .collect();
        read.routes
            .links
            .retain(|link| !refused.contains(&route_key(&link.href)));
        Ok(read)
    }

    fn read_batches<D: PageDriver + ?Sized>(
        &self,
        driver: &mut D,
        forms: bool,
    ) -> Result<RouteRead, DriverError> {
        let mut first = Routes::default();
        let mut refused: Vec<(RouteLink, String)> = Vec::new();
        let mut incomplete = false;
        let mut start = Some(0_usize);
        let mut batches = 0_usize;
        while let Some(at) = start {
            let fetched = if forms {
                driver.forms_from(at)
            } else {
                driver.routes_from(at)
            };
            let batch = soft(fetched)?.unwrap_or_else(|_| {
                incomplete = true;
                Routes::default()
            });
            incomplete |= batch.truncated;
            if batches == 0 {
                first.location = batch.location;
            }
            for link in batch.links {
                if let Some(rule) = self.avoid.link_label_rule(&link) {
                    if refused.len() < MAX_PAGE_REFUSALS {
                        refused.push((link, rule.to_owned()));
                    } else {
                        incomplete = true;
                    }
                } else if !forms && first.links.len() < MAX_ROUTES {
                    first.links.push(link);
                }
            }
            batches += 1;
            start = batch.next;
            if start.is_some() && (batches >= MAX_ROUTE_BATCHES || incomplete) {
                incomplete = true;
                break;
            }
        }
        Ok(RouteRead {
            routes: first,
            refused,
            incomplete,
        })
    }

    /// Loads `url` and reads the state. `Ok(Err(text))`: it did not load.
    fn load<D: PageDriver + ?Sized>(
        &self,
        driver: &mut D,
        url: &str,
        run: &mut Run<'_>,
    ) -> Result<Result<Loaded, String>, DriverError> {
        if let Some(path) = Url::parse(url)
            .ok()
            .filter(|u| u.fragment().is_some())
            .map(|mut u| {
                // Loading the same address with a fragment is a same-document
                // navigation: load the document first so the DOM is fresh.
                u.set_fragment(None);
                u.to_string()
            })
            && let Err(e) = soft(driver.navigate(&path))?
        {
            return Ok(Err(e.to_string()));
        }
        let navigation = match soft(driver.navigate(url))? {
            Ok(n) => n,
            Err(e) => return Ok(Err(e.to_string())),
        };
        if let Some(error) = navigation.error {
            return Ok(Err(error));
        }
        self.quiet(driver, run)?;
        if let Ok(activity) = soft(driver.take_activity())? {
            run.report.load_requests = run.report.load_requests.saturating_add(activity.requests);
        }
        let RouteRead {
            routes,
            refused,
            incomplete: link_evidence_incomplete,
        } = self.read_routes(driver)?;
        let (elements, truncated) = match soft(driver.interactive_elements())? {
            Ok(e) => (e.elements, e.truncated),
            Err(_) => (Vec::new(), true),
        };
        let location = if routes.location.is_empty() {
            url.to_owned()
        } else {
            routes.location
        };
        Ok(Ok(Loaded {
            location,
            links: routes.links,
            refused,
            link_evidence_incomplete,
            elements,
            truncated,
        }))
    }

    /// Queues `url` as a state of this page unless its route is queued.
    fn enqueue(run: &mut Run<'_>, url: &Url, from_action: Option<usize>) {
        let key = route_key(url.as_str());
        if run.queued.len() < MAX_ROUTES && run.queued.insert(key) {
            run.queue.push_back((url.to_string(), from_action));
        }
    }

    /// The page's links were not all judged: the crawl stops
    /// (`link-evidence-incomplete`) and the boundary refuses every later
    /// safe request.
    fn link_evidence_incomplete(&self, run: &mut Run<'_>) {
        run.report.link_evidence_incomplete = true;
        if let Some(boundary) = &self.boundary {
            boundary.set_evidence_incomplete();
        }
    }

    /// A destination refused on this page is refused for the whole crawl:
    /// remembered in the report (for the frontier) and at the boundary. A
    /// hash route is a client-side destination of its own and is not (the
    /// frontier would key it as the page it lives on); the rule is read on
    /// the address without its fragment.
    fn refuse_destination(&self, run: &mut Run<'_>, href: &str, rule: Option<&str>) {
        let Ok(mut url) = Url::parse(href) else {
            return;
        };
        if url.fragment().and_then(hash_route).is_some() || !run.scope.allows(&url) {
            return;
        }
        url.set_fragment(None);
        let Some(rule) = rule
            .map(str::to_owned)
            .or_else(|| self.avoid.rule_url(&url).map(str::to_owned))
        else {
            return;
        };
        run.report.refuse_route(&url, &rule);
        if let Some(boundary) = &self.boundary {
            boundary.refuse(&url, &rule);
        }
    }

    /// A route seen (a link or a route change): reported and, for a hash
    /// route or a route change, queued.
    fn saw_route(&self, run: &mut Run<'_>, href: &str, queue: Queue) {
        let Ok(url) = Url::parse(href) else { return };
        if !matches!(url.scheme(), "http" | "https") {
            return;
        }
        if self.avoid.matches_href(href) {
            self.refuse_destination(run, href, None);
            return;
        }
        if !run.scope.allows(&url) {
            return;
        }
        run.report.route(&url);
        if let Queue::Yes(from_action) = queue {
            Self::enqueue(run, &url, from_action);
        }
    }

    fn states<D: PageDriver + ?Sized>(
        &mut self,
        driver: &mut D,
        run: &mut Run<'_>,
    ) -> Result<(), DriverError> {
        let mut loaded_states = 0_usize;
        while let Some((url, from_action)) = run.queue.pop_front() {
            // Link evidence incomplete: no more pages are loaded.
            if run.report.link_evidence_incomplete {
                run.report
                    .new_state(&url, from_action, StateStatus::OverCap);
                continue;
            }
            if loaded_states >= self.config.max_states {
                run.report.caps.insert(Cap::States);
                run.report
                    .new_state(&url, from_action, StateStatus::OverCap);
                continue;
            }
            if let Some(cap) = self.out_of_time(run) {
                run.report.caps.insert(cap);
                run.report
                    .new_state(&url, from_action, StateStatus::OverCap);
                continue;
            }
            loaded_states += 1;
            match self.state(driver, run, &url, from_action)? {
                None => {}
                Some(Stop::State(cap)) => {
                    run.report.caps.insert(cap);
                }
                Some(Stop::Page(cap)) => {
                    run.report.caps.insert(cap);
                    while let Some((url, from)) = run.queue.pop_front() {
                        run.report.new_state(&url, from, StateStatus::OverCap);
                    }
                }
            }
        }
        Ok(())
    }

    /// Loads and explores one state.
    fn state<D: PageDriver + ?Sized>(
        &mut self,
        driver: &mut D,
        run: &mut Run<'_>,
        url: &str,
        from_action: Option<usize>,
    ) -> Result<Option<Stop>, DriverError> {
        let index = run
            .report
            .new_state(url, from_action, StateStatus::Explored);
        let loaded = match self.load(driver, url, run)? {
            Ok(loaded) => loaded,
            Err(error) => {
                let state = &mut run.report.states[index];
                state.status = StateStatus::NotLoaded;
                state.note = Some(shown_note(&error));
                return Ok(None);
            }
        };
        let key = StateKey::of(&loaded.location, &loaded.elements);
        {
            let state = &mut run.report.states[index];
            state.key = Some(key.clone());
            state.elements = loaded.elements.len();
            state.elements_truncated = loaded.truncated;
        }
        self.absorb(run, index, &loaded);
        // The links of this page were not all judged: nothing is planned or
        // run from it (the boundary refuses what it would send anyway).
        if run.report.link_evidence_incomplete {
            return Ok(None);
        }
        let planner = Planner {
            avoid: &self.avoid,
            forms: self.config.forms,
            scope: run.scope,
            location: Url::parse(&loaded.location).ok(),
        };
        let plan = planner.plan(&loaded.elements);
        // An element skipped as avoided refuses what it leads to, before
        // any route is queued: a neutral link to the same address goes too.
        let mut refused_here = HashSet::new();
        for (element, reason, rule) in &plan.skipped {
            if let (SkipReason::DestructiveLabel, Some(rule)) = (reason, rule) {
                self.refuse_skipped(run, element, &loaded.elements, rule);
                refused_here.extend(
                    [&element.href, &element.action, &element.form_action]
                        .into_iter()
                        .flatten()
                        .map(|a| route_key(a))
                        .chain(
                            loaded
                                .elements
                                .iter()
                                .filter(|m| {
                                    element.kind == ElementKind::Form
                                        && m.form.as_deref() == Some(element.selector.as_str())
                                })
                                .filter_map(|m| m.form_action.as_deref().map(route_key)),
                        ),
                );
            }
        }
        for link in loaded
            .links
            .iter()
            .filter(|l| !refused_here.contains(&route_key(&l.href)))
        {
            let queue = if link.hash_route {
                Queue::Yes(None)
            } else {
                Queue::No
            };
            self.saw_route(run, &link.href, queue);
        }
        if self.known.contains(&key) {
            run.report.states[index].status = StateStatus::Known;
            return Ok(None);
        }
        if self.known.len() >= MAX_KNOWN_STATES {
            run.report.states[index].status = StateStatus::OverCap;
            return Ok(Some(Stop::Page(Cap::KnownStates)));
        }
        self.known.insert(key.clone());
        for (element, reason, rule) in &plan.skipped {
            run.report.skip(index, element, *reason, rule.clone());
        }
        self.actions(driver, run, index, url, &key, plan.actions)
    }

    /// What every load of a page (the first, a reload) tells the crawl: an
    /// incomplete reading stops it, and each refused route is reported and
    /// refused for the whole crawl. Done before anything is planned or run.
    fn absorb(&self, run: &mut Run<'_>, index: usize, loaded: &Loaded) {
        if loaded.link_evidence_incomplete {
            self.link_evidence_incomplete(run);
        }
        for (link, rule) in &loaded.refused {
            run.report.skip_route(index, link, rule);
            self.refuse_destination(run, &link.href, Some(rule));
        }
    }

    /// An element skipped as destructive or avoided refuses the destinations
    /// it leads to (its link, its form's action, its owner form's action)
    /// for the whole crawl, through the same path as a refused route.
    fn refuse_skipped(&self, run: &mut Run<'_>, element: &Element, all: &[Element], rule: &str) {
        let owner = element.form.as_deref().and_then(|selector| {
            all.iter()
                .find(|f| f.kind == ElementKind::Form && f.selector == selector)
        });
        let members = all
            .iter()
            .filter(|m| {
                element.kind == ElementKind::Form
                    && m.form.as_deref() == Some(element.selector.as_str())
            })
            .map(|m| &m.form_action);
        for href in [&element.href, &element.action, &element.form_action]
            .into_iter()
            .chain(owner.map(|f| &f.action))
            .chain(members)
            .flatten()
        {
            self.refuse_destination(run, href, Some(rule));
        }
    }

    /// The rule that refuses `element`'s destination on this load, if any
    /// refused route of the page is the same destination.
    fn refused_here(element: &Element, loaded: &Loaded) -> Option<String> {
        let owner = element.form.as_deref().and_then(|selector| {
            loaded
                .elements
                .iter()
                .find(|f| f.kind == ElementKind::Form && f.selector == selector)
        });
        let keys: Vec<String> = [&element.href, &element.action, &element.form_action]
            .into_iter()
            .chain(owner.map(|f| &f.action))
            .flatten()
            .map(|a| route_key(a))
            .collect();
        loaded
            .refused
            .iter()
            .find(|(link, _)| keys.contains(&route_key(&link.href)))
            .map(|(_, rule)| rule.clone())
    }

    /// Which cap stops the next action, if any.
    fn action_cap(&self, run: &Run<'_>, done_here: usize) -> Option<Stop> {
        if let Some(cap) = self.out_of_time(run) {
            return Some(Stop::Page(cap));
        }
        if run.budget.actions == 0 {
            return Some(Stop::Page(Cap::CrawlActions));
        }
        if run.page_actions >= self.config.max_actions {
            return Some(Stop::Page(Cap::Actions));
        }
        if done_here >= self.config.max_actions_per_state {
            return Some(Stop::State(Cap::StateActions));
        }
        None
    }

    /// Tries each planned action of state `index`, reloading between them.
    fn actions<D: PageDriver + ?Sized>(
        &self,
        driver: &mut D,
        run: &mut Run<'_>,
        index: usize,
        url: &str,
        key: &StateKey,
        planned: Vec<Planned>,
    ) -> Result<Option<Stop>, DriverError> {
        let mut done_here = 0_usize;
        let mut fresh = true;
        for action in planned {
            if run.report.link_evidence_incomplete {
                return Ok(None);
            }
            if let Some(stop) = self.action_cap(run, done_here) {
                return Ok(Some(stop));
            }
            if !fresh {
                match self.reload(driver, run, index, url, key, &action)? {
                    Reload::Ready(None) => {}
                    Reload::Ready(Some((reason, rule))) => {
                        run.report.skip(index, &action.element, reason, rule);
                        fresh = true;
                        continue;
                    }
                    Reload::Gone => {
                        fresh = true;
                        continue;
                    }
                    Reload::Lost(note) => {
                        run.report.states[index].note = Some(shown_note(&note));
                        return Ok(None);
                    }
                }
            }
            done_here += 1;
            run.page_actions += 1;
            run.budget.actions = run.budget.actions.saturating_sub(1);
            let report = self.act(driver, run, index, &action)?;
            fresh = report.requests == 0
                && report.route_changes == 0
                && report.dom_mutations == 0
                && report.dialogs == 0
                && report.error.is_none();
            run.report.actions.push(report);
        }
        Ok(None)
    }

    /// Loads the state again before an action and checks the element
    /// once more.
    fn reload<D: PageDriver + ?Sized>(
        &self,
        driver: &mut D,
        run: &mut Run<'_>,
        index: usize,
        url: &str,
        key: &StateKey,
        action: &Planned,
    ) -> Result<Reload, DriverError> {
        let loaded = match self.load(driver, url, run)? {
            Ok(loaded) => loaded,
            Err(error) => return Ok(Reload::Lost(format!("reload failed: {error}"))),
        };
        self.absorb(run, index, &loaded);
        if run.report.link_evidence_incomplete {
            return Ok(Reload::Lost(
                "link evidence incomplete on reload".to_owned(),
            ));
        }
        if route_key(&loaded.location) != key.route {
            // bn-2sga: the address recorded whole before it is cut; one
            // the driver may have cut (at its cap) is withheld.
            let landed = if loaded.location.chars().count() >= super::driver::MAX_HREF {
                teapot_core::redact::WITHHELD_CUT.to_owned()
            } else {
                RecordedUrl::record_cut(&loaded.location, MAX_REPORT_TEXT).into_string()
            };
            return Ok(Reload::Lost(format!("reload landed on {landed}")));
        }
        let Some(now) = loaded
            .elements
            .iter()
            .find(|e| e.selector == action.element.selector && e.kind == action.element.kind)
        else {
            return Ok(Reload::Gone);
        };
        if let Some(rule) = Self::refused_here(now, &loaded) {
            return Ok(Reload::Ready(Some((
                SkipReason::DestructiveLabel,
                Some(rule),
            ))));
        }
        let planner = Planner {
            avoid: &self.avoid,
            forms: self.config.forms,
            scope: run.scope,
            location: Url::parse(&loaded.location).ok(),
        };
        Ok(Reload::Ready(match planner.decide(now, &loaded.elements) {
            Ok(Some(_)) => None,
            Ok(None) => return Ok(Reload::Gone),
            Err(reason) => {
                let rule = planner.rule_of(now, &loaded.elements);
                if let (SkipReason::DestructiveLabel, Some(rule)) = (reason, &rule) {
                    self.refuse_skipped(run, now, &loaded.elements, rule);
                }
                Some((reason, rule))
            }
        }))
    }

    /// Does one action and records what it caused.
    fn act<D: PageDriver + ?Sized>(
        &self,
        driver: &mut D,
        run: &mut Run<'_>,
        state: usize,
        action: &Planned,
    ) -> Result<ActionReport, DriverError> {
        // What happened before the action is not the action's.
        if let Ok(before) = soft(driver.take_activity())? {
            run.report.load_requests = run.report.load_requests.saturating_add(before.requests);
        }
        let selector = action.element.selector.as_str();
        let mut fields = 0_usize;
        let mut blocked: Option<String> = None;
        let done = match action.kind {
            ActionKind::Click => soft(driver.click(selector))?,
            ActionKind::Fill => {
                let value = action.fields.first().map_or("", |f| f.1.as_str());
                soft(driver.fill(selector, value))?
            }
            ActionKind::Submit => {
                for (field, value) in &action.fields {
                    if soft(driver.fill(field, value))?.is_ok() {
                        fields += 1;
                    }
                }
                // The request as it is now, after every fill (what the
                // planner judged was a snapshot).
                match soft(driver.form_request(selector))? {
                    // A form that cannot be read is not submitted.
                    Err(e) => Err(e),
                    Ok(req) => match self.vet_request(&req) {
                        Some(rule) => {
                            blocked = Some(rule);
                            Ok(())
                        }
                        // A GET form is never submitted by the page: its
                        // submit handlers could change what is sent after
                        // this look. The crawler builds the address from
                        // what it vetted and goes there.
                        None if !req.method.trim().eq_ignore_ascii_case("post") => {
                            if let Some(address) = get_address(&req) {
                                soft(driver.navigate(&address))?.and_then(|nav| {
                                    nav.error.map_or(Ok(()), |message| {
                                        Err(DriverError::Failed {
                                            method: "Page.navigate".to_owned(),
                                            message,
                                        })
                                    })
                                })
                            } else {
                                blocked = Some("form-changed".to_owned());
                                Ok(())
                            }
                        }
                        None => soft(driver.submit(selector))?,
                    },
                }
            }
        };
        if let Some(rule) = &blocked {
            self.refuse_skipped(run, &action.element, &[], rule);
            run.report.skip(
                state,
                &action.element,
                SkipReason::DestructiveLabel,
                Some(rule.clone()),
            );
        }
        let quiet = self.quiet(driver, run)?;
        let activity = soft(driver.take_activity())?.unwrap_or_default();
        let index = run.report.actions.len();
        let route_changes = u64::try_from(activity.route_changes.len())
            .unwrap_or(u64::MAX)
            .saturating_add(activity.route_changes_dropped);
        run.report.route_changes = run.report.route_changes.saturating_add(route_changes);
        for change in &activity.route_changes {
            self.saw_route(run, &change.url, Queue::Yes(Some(index)));
        }
        let new_state = if route_changes == 0 && activity.dom_mutations > 0 {
            self.deeper(driver, run, index)?
        } else {
            None
        };
        Ok(ActionReport {
            state,
            kind: action.kind,
            selector: shown_selector(selector),
            element: action.element.kind,
            label: shown_label(
                &action.element.label,
                action.element.label_full.as_deref(),
                action.element.label_cut,
            ),
            fields,
            requests: activity.requests,
            route_changes,
            dom_mutations: activity.dom_mutations,
            dialogs: activity.dialogs,
            quiet,
            new_state,
            error: blocked
                .map(|rule| {
                    shown_note(&format!(
                        "not submitted: the live request trips the avoid rule {rule}"
                    ))
                })
                .or_else(|| done.err().map(|e| shown_note(&e.to_string()))),
        })
    }

    /// What stops a submit now, if anything: the avoid rules
    /// ([`Self::judge_request`]); then, for a `POST` under `--forms all`,
    /// what the wire could not compare (a file, an encoding other than
    /// urlencoded or multipart, a form too large to read). A `POST` that
    /// passes is recorded as an approval, which is all the wire lets
    /// through, once.
    fn vet_request(&self, request: &FormRequest) -> Option<String> {
        if let Some(rule) = self.judge_request(request) {
            return Some(rule);
        }
        if request.has_file && self.avoid.state_rules() {
            return Some("form-file".to_owned());
        }
        let boundary = self.boundary.as_ref()?;
        if !boundary.forms_all() || !request.method.trim().eq_ignore_ascii_case("post") {
            return None;
        }
        if request.too_large {
            return Some("form-too-large".to_owned());
        }
        if request.has_file {
            return Some("form-file".to_owned());
        }
        let enctype = request.enctype.trim().to_ascii_lowercase();
        let multipart = enctype == "multipart/form-data";
        if !multipart && !enctype.is_empty() && enctype != "application/x-www-form-urlencoded" {
            return Some("form-encoding".to_owned());
        }
        let Ok(url) = Url::parse(&request.action) else {
            return Some("form-changed".to_owned());
        };
        boundary.approve(crate::jobs::FormApproval {
            url: url.as_str().to_owned(),
            pairs: request.pairs.clone(),
            multipart,
        });
        None
    }

    /// The avoid rule the request a submit would send now trips, if any:
    /// the planner's rules on the live form (module doc, "What is never
    /// tried"). A request too large to read is refused.
    fn judge_request(&self, request: &FormRequest) -> Option<String> {
        if !self.avoid.state_rules() {
            return None;
        }
        if request.too_large {
            return Some("form-too-large".to_owned());
        }
        if request.has_password {
            return Some("password-form".to_owned());
        }
        if let Some(rule) = request
            .pairs
            .iter()
            .find_map(|(name, _)| self.avoid.match_field(name))
        {
            return Some(rule.to_owned());
        }
        // The same matcher over each name and value and the urlencoded view
        // of all pairs, for a `GET` and a `POST` alike: a hidden
        // `action=disable` is as risky in a body as in a query.
        if let Some(rule) = self
            .avoid
            .form_pairs_hit(request.pairs.iter().map(|(n, v)| (n.as_str(), v.as_str())))
        {
            return Some(rule.to_owned());
        }
        let post = request.method.trim().eq_ignore_ascii_case("post");
        let Ok(mut url) = Url::parse(&request.action) else {
            return self.avoid.rule_href(&request.action).map(str::to_owned);
        };
        if !post {
            url.query_pairs_mut()
                .clear()
                .extend_pairs(request.pairs.iter().map(|(n, v)| (n, v)));
        }
        self.avoid.rule_url(&url).map(str::to_owned)
    }

    /// A DOM change without a route change: a new state one deep, recorded
    /// and not explored, if its key is new.
    fn deeper<D: PageDriver + ?Sized>(
        &self,
        driver: &mut D,
        run: &mut Run<'_>,
        action: usize,
    ) -> Result<Option<usize>, DriverError> {
        let Ok(elements) = soft(driver.interactive_elements())? else {
            return Ok(None);
        };
        let location = soft(driver.routes())?.map_or_else(|_| String::new(), |r| r.location);
        let key = StateKey::of(&location, &elements.elements);
        let seen = self.known.contains(&key)
            || run
                .report
                .states
                .iter()
                .any(|s| s.key.as_ref() == Some(&key));
        if seen || run.report.states.len() >= MAX_ROUTES {
            return Ok(None);
        }
        let index = run
            .report
            .new_state(&location, Some(action), StateStatus::Deeper);
        let state = &mut run.report.states[index];
        state.key = Some(key);
        state.elements = elements.elements.len();
        state.elements_truncated = elements.truncated;
        Ok(Some(index))
    }
}

/// The address a `GET` form submits to: its action with its entries, in
/// order, as the query (the browser's encoding); `None` when the action
/// does not parse.
fn get_address(request: &FormRequest) -> Option<String> {
    let mut url = Url::parse(&request.action).ok()?;
    url.query_pairs_mut()
        .clear()
        .extend_pairs(request.pairs.iter().map(|(n, v)| (n, v)));
    Some(url.as_str().to_owned())
}

/// Whether a route seen is also queued as a state of this page.
#[derive(Debug, Clone, Copy)]
enum Queue {
    /// Reported only.
    No,
    /// Queued, found by this action (`None`: a hash-route link).
    Yes(Option<usize>),
}

/// The state after a reload.
enum Reload {
    /// Ready; `Some` when the element must now be skipped.
    Ready(Option<(SkipReason, Option<String>)>),
    /// The element is not there any more (or needs no action now).
    Gone,
    /// The state could not be reached again.
    Lost(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// bn-2sga: every page text the explorer's report keeps is a
    /// [`RecordedText`] (a field of another type does not compile here; the
    /// API's `crawl_page_text_is_recorded_text_made_only_by_the_recorder`
    /// holds the shown types). A state's key is identity, never shown.
    #[test]
    fn page_text_is_recorded_text() {
        fn kept<'a>(
            skipped: &'a Skipped,
            action: &'a ActionReport,
            state: &'a StateReport,
            page: &'a PageReport,
            refused: &'a crate::jobs::RefusedRequest,
        ) -> Vec<&'a RecordedText> {
            let mut all = vec![
                &skipped.selector,
                &skipped.label,
                &action.selector,
                &action.label,
                &refused.what,
            ];
            all.extend(action.error.as_ref());
            all.extend(state.note.as_ref());
            all.extend(page.failure.as_ref());
            all
        }
        let _ = kept;
        let secret = "SECRET2sga";
        let mut state = StateReport {
            key: Some(StateKey::of(&format!("not a url token={secret}"), &[])),
            url: RecordedUrl::default(),
            elements: 0,
            elements_truncated: false,
            from_action: None,
            status: StateStatus::Explored,
            note: None,
        };
        let shown = serde_json::to_string(&state).expect("json");
        assert!(!shown.contains(secret), "{shown}");
        // The raw route stays for identity.
        assert!(state.key.take().is_some_and(|k| k.route.contains(secret)));
    }

    /// A label is recorded from the whole text the matcher read, then cut:
    /// a secret before the cut or across it does not survive; a label the
    /// driver got cut is withheld; a selector's escaped and quoted values
    /// are recorded; a cut route address is withheld.
    #[test]
    fn shown_labels_and_selectors_are_recorded_before_the_cut() {
        let secret = "SECRET2sga";
        for at in [0, MAX_REPORT_LABEL - 12, MAX_REPORT_LABEL - 3] {
            let full = format!(
                "{}http://user:pass@h.test/?token={secret} x",
                "a".repeat(at)
            );
            let shown = shown_label(&full[..full.len().min(10)], Some(&full), false);
            assert!(
                !shown.contains(secret) && !shown.contains("pass@"),
                "{shown}"
            );
            assert!(shown.chars().count() <= MAX_REPORT_LABEL);
            let cut = shown_label(&full[..full.len().min(MAX_REPORT_LABEL)], None, true);
            assert_eq!(cut.as_str(), teapot_core::redact::WITHHELD_CUT);
        }
        let selector = shown_selector(&format!(
            "a[href=\"http\\:\\/\\/user\\:pass\\@h.test\\/\\?token\\={secret}\"]"
        ));
        assert!(
            !selector.contains(secret) && !selector.contains("pass@"),
            "{selector}"
        );
        let route = route_selector(&format!("http://user:pass@h.test/?token={secret}"), false);
        assert!(
            !route.contains(secret) && !route.contains("pass@"),
            "{route}"
        );
        let cut = route_selector("http://user:pa", true);
        assert!(cut.ends_with(teapot_core::redact::WITHHELD_CUT), "{cut}");
    }
}
