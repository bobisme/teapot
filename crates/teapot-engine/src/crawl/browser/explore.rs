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
//!   count as well. The built-in list: logout, log out, logoff, log off,
//!   signout, sign out, sign off, delete, remove, destroy, erase, purge,
//!   wipe, deactivate, terminate, close account, cancel, cancel account,
//!   unsubscribe, revoke, reset, pay, buy, purchase, checkout, check out,
//!   confirm order, place order, submit order, transfer; words from
//!   `[crawl] avoid` are added to it, never replace it. Matching is on word
//!   boundaries and case-insensitive: the text is split into words at every
//!   character that is not a letter or digit and at a lower-to-upper case
//!   change (`deleteAccount`, `sign-out`), and a phrase matches a run of
//!   whole words, so "Orders" does not match "order" and "Undelete" does
//!   not match "delete".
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
use teapot_core::discover::Url;
use teapot_core::html::{Enctype, Field, FieldKind, Form as HtmlForm, FormMethod};
use teapot_core::shape::{Input, Shape};

use super::driver::{DriverError, Element, ElementKind, PageDriver, RouteLink};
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
/// Fields filled in one form.
pub const MAX_FIELDS_PER_FORM: usize = 32;
/// Characters of a label kept in the report.
pub const MAX_REPORT_LABEL: usize = 80;
/// Characters of a selector or URL kept in the report.
pub const MAX_REPORT_TEXT: usize = 512;
/// Characters of one text read by the avoid check.
pub const MAX_AVOID_TEXT: usize = 4096;
/// Words a caller may add to the avoid list.
pub const MAX_EXTRA_AVOID: usize = 64;

/// The built-in avoid list: words and phrases that mark an element as
/// destructive. Matched on word boundaries, case-insensitive (module doc,
/// "What is never tried").
// one destructive-words matcher with the crawl frontier (bn-3n26): this
// list, `words` and `destructive_match` move to bn-3n26's one matcher.
const DESTRUCTIVE_WORDS: &[&str] = &[
    "logout",
    "log out",
    "logoff",
    "log off",
    "signout",
    "sign out",
    "sign off",
    "delete",
    "remove",
    "destroy",
    "erase",
    "purge",
    "wipe",
    "deactivate",
    "terminate",
    "close account",
    "cancel",
    "cancel account",
    "unsubscribe",
    "revoke",
    "reset",
    "pay",
    "buy",
    "purchase",
    "checkout",
    "check out",
    "confirm order",
    "place order",
    "submit order",
    "transfer",
];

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvoidList {
    /// Each phrase as its words.
    phrases: Vec<Vec<String>>,
}

impl Default for AvoidList {
    fn default() -> Self {
        Self::new(&[])
    }
}

impl AvoidList {
    /// The built-in list (module doc) plus `extra` (for example `[crawl] avoid`; at
    /// most [`MAX_EXTRA_AVOID`] are read, empty ones are ignored).
    #[must_use]
    pub fn new(extra: &[String]) -> Self {
        let mut phrases: Vec<Vec<String>> = Vec::new();
        let builtin = DESTRUCTIVE_WORDS.iter().copied();
        let extra = extra.iter().take(MAX_EXTRA_AVOID).map(String::as_str);
        for phrase in builtin.chain(extra) {
            let phrase = words(phrase);
            if !phrase.is_empty() && !phrases.contains(&phrase) {
                phrases.push(phrase);
            }
        }
        Self { phrases }
    }

    /// True when `text` contains one of the phrases as whole words.
    #[must_use]
    pub fn matches(&self, text: &str) -> bool {
        // one destructive-words matcher with the crawl frontier (bn-3n26)
        destructive_match(&self.phrases, text)
    }

    /// True when the address part of `href` after its authority (path,
    /// query and fragment, percent-decoded) matches. An address that does
    /// not parse is read whole.
    #[must_use]
    pub fn matches_href(&self, href: &str) -> bool {
        let href: String = href.chars().take(MAX_AVOID_TEXT).collect();
        Url::parse(&href).map_or_else(
            |_| self.matches(&percent_decode(&href)),
            |url| {
                let mut text = percent_decode(url.path());
                for part in [url.query(), url.fragment()].into_iter().flatten() {
                    text.push(' ');
                    text.push_str(&percent_decode(part));
                }
                self.matches(&text)
            },
        )
    }
}

/// True when `text` contains one of `phrases` (each as its words) as a run
/// of whole words.
fn destructive_match(phrases: &[Vec<String>], text: &str) -> bool {
    let found = words(text);
    phrases.iter().any(|phrase| {
        found
            .windows(phrase.len())
            .any(|window| window == phrase.as_slice())
    })
}

/// `text` as lower-case words: split at every character that is not a
/// letter or digit and at a lower-to-upper case change.
fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut after_lower = false;
    for c in text.chars().take(MAX_AVOID_TEXT) {
        if c.is_alphanumeric() {
            if c.is_uppercase() && after_lower && !word.is_empty() {
                out.push(std::mem::take(&mut word));
            }
            after_lower = c.is_lowercase() || c.is_numeric();
            word.extend(c.to_lowercase());
        } else {
            after_lower = false;
            if !word.is_empty() {
                out.push(std::mem::take(&mut word));
            }
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

/// `%XX` decoded (lossy UTF-8); a bad escape is kept as it is.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = bytes
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (bytes[i], hex) {
            (b'%', Some(byte)) => {
                out.push(byte);
                i += 3;
            }
            (byte, _) => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The first `max` characters of `s`.
fn clip(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// A state: route plus element hash (module doc, "What a state is").
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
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

/// The route part of a [`StateKey`].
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
    /// The selector, clipped.
    pub selector: String,
    /// What it is.
    pub kind: ElementKind,
    /// Its label, clipped.
    pub label: String,
    /// Why.
    pub reason: SkipReason,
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
    /// The element's selector, clipped.
    pub selector: String,
    /// What the element is.
    pub element: ElementKind,
    /// Its label, clipped.
    pub label: String,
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
    /// The driver could not do it, clipped.
    pub error: Option<String>,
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
    /// Its key (empty when not loaded).
    pub key: Option<StateKey>,
    /// The address it was loaded from, clipped.
    pub url: String,
    /// Its interactive elements.
    pub elements: usize,
    /// The driver left some elements out.
    pub elements_truncated: bool,
    /// The action that found it.
    pub from_action: Option<usize>,
    /// What became of it.
    pub status: StateStatus,
    /// Why it stopped early (a reload failed or landed elsewhere), clipped.
    pub note: Option<String>,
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
    /// The page asked for, clipped.
    pub url: String,
    /// The states loaded or found, in order found.
    pub states: Vec<StateReport>,
    /// The actions, in order.
    pub actions: Vec<ActionReport>,
    /// Elements not tried (the first [`MAX_SKIPPED`]).
    pub skipped: Vec<Skipped>,
    /// Every skip, by reason.
    pub skipped_counts: SkipCounts,
    /// In-scope, non-destructive routes seen (links and route changes),
    /// each once, for the frontier (the first [`MAX_ROUTES`]).
    pub routes: Vec<String>,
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
    /// The browser session failed and exploration stopped, clipped.
    pub failure: Option<String>,
    /// The failure means the browser is gone: the caller ends it.
    pub browser_lost: bool,
    /// Time spent, by the engine clock, in milliseconds.
    pub elapsed_ms: u64,
}

impl PageReport {
    fn new(url: &str) -> Self {
        Self {
            url: clip(url, MAX_REPORT_TEXT),
            states: Vec::new(),
            actions: Vec::new(),
            skipped: Vec::new(),
            skipped_counts: SkipCounts::default(),
            routes: Vec::new(),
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

    fn skip(&mut self, state: usize, element: &Element, reason: SkipReason) {
        self.skipped_counts.add(reason);
        if self.skipped.len() < MAX_SKIPPED {
            self.skipped.push(Skipped {
                state,
                selector: clip(&element.selector, MAX_REPORT_TEXT),
                kind: element.kind,
                label: clip(&element.label, MAX_REPORT_LABEL),
                reason,
            });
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
            url: clip(url, MAX_REPORT_TEXT),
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
    skipped: Vec<(Element, SkipReason)>,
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
        if self.avoid.matches(&element.label) {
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

    fn form(&self, form: &Element, members: &[&Element]) -> Result<Planned, SkipReason> {
        let destructive = self.avoid.matches(&form.label)
            || form
                .action
                .as_deref()
                .is_some_and(|a| self.avoid.matches_href(a))
            || members.iter().any(|m| self.avoid.matches(&m.label));
        if destructive {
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
        if self.avoid.matches(&element.label) {
            return Err(SkipReason::DestructiveLabel);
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
                Err(reason) => skipped.push((element.clone(), reason)),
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
    links: Vec<RouteLink>,
    elements: Vec<Element>,
    truncated: bool,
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
        }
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
            run.report.failure = Some(clip(&e.to_string(), MAX_REPORT_TEXT));
            run.report.browser_lost = true;
        }
        let spent = self.clock.monotonic().saturating_sub(start);
        run.report.elapsed_ms = u64::try_from(spent.as_millis()).unwrap_or(u64::MAX);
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
        let routes = soft(driver.routes())?.unwrap_or_default();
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

    /// A route seen (a link or a route change): reported and, for a hash
    /// route or a route change, queued.
    fn saw_route(&self, run: &mut Run<'_>, href: &str, queue: Queue) {
        let Ok(url) = Url::parse(href) else { return };
        if !matches!(url.scheme(), "http" | "https")
            || self.avoid.matches_href(href)
            || !run.scope.allows(&url)
        {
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
                state.note = Some(clip(&error, MAX_REPORT_TEXT));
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
        for link in &loaded.links {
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
        let planner = Planner {
            avoid: &self.avoid,
            forms: self.config.forms,
            scope: run.scope,
            location: Url::parse(&loaded.location).ok(),
        };
        let plan = planner.plan(&loaded.elements);
        for (element, reason) in &plan.skipped {
            run.report.skip(index, element, *reason);
        }
        self.actions(driver, run, index, url, &key, plan.actions)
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
            if let Some(stop) = self.action_cap(run, done_here) {
                return Ok(Some(stop));
            }
            if !fresh {
                match self.reload(driver, run, url, key, &action)? {
                    Reload::Ready(None) => {}
                    Reload::Ready(Some(reason)) => {
                        run.report.skip(index, &action.element, reason);
                        fresh = true;
                        continue;
                    }
                    Reload::Gone => {
                        fresh = true;
                        continue;
                    }
                    Reload::Lost(note) => {
                        run.report.states[index].note = Some(clip(&note, MAX_REPORT_TEXT));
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
        url: &str,
        key: &StateKey,
        action: &Planned,
    ) -> Result<Reload, DriverError> {
        let loaded = match self.load(driver, url, run)? {
            Ok(loaded) => loaded,
            Err(error) => return Ok(Reload::Lost(format!("reload failed: {error}"))),
        };
        if route_key(&loaded.location) != key.route {
            return Ok(Reload::Lost(format!(
                "reload landed on {}",
                clip(&loaded.location, MAX_REPORT_TEXT)
            )));
        }
        let Some(now) = loaded
            .elements
            .iter()
            .find(|e| e.selector == action.element.selector && e.kind == action.element.kind)
        else {
            return Ok(Reload::Gone);
        };
        let planner = Planner {
            avoid: &self.avoid,
            forms: self.config.forms,
            scope: run.scope,
            location: Url::parse(&loaded.location).ok(),
        };
        Ok(Reload::Ready(match planner.decide(now, &loaded.elements) {
            Ok(Some(_)) => None,
            Ok(None) => return Ok(Reload::Gone),
            Err(reason) => Some(reason),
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
                soft(driver.submit(selector))?
            }
        };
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
            selector: clip(selector, MAX_REPORT_TEXT),
            element: action.element.kind,
            label: clip(&action.element.label, MAX_REPORT_LABEL),
            fields,
            requests: activity.requests,
            route_changes,
            dom_mutations: activity.dom_mutations,
            dialogs: activity.dialogs,
            quiet,
            new_state,
            error: done.err().map(|e| clip(&e.to_string(), MAX_REPORT_TEXT)),
        })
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
    Ready(Option<SkipReason>),
    /// The element is not there any more (or needs no action now).
    Gone,
    /// The state could not be reached again.
    Lost(String),
}
