//! CDP for crawling.
//!
//! Plan 9.1; over the product client [`crate::browser::cdp::Cdp`]:
//! `Network.enable` with an in-flight request count ([`Driver::wait_quiet`]),
//! [`Driver::interactive_elements`] and [`Driver::routes`] by one page script
//! (`driver.js` beside this file, with a size limit on its result),
//! [`Driver::click`], [`Driver::fill`], [`Driver::submit`], [`Driver::back`],
//! route changes (`Page.frameNavigated`, `Page.navigatedWithinDocument`) and
//! a DOM mutation count ([`Driver::take_activity`]), and
//! [`Driver::set_cookies`] through `Network.setCookie`.
//!
//! ## Order of use
//!
//! The owner (bn-11yf) launches the browser, opens a blank tab with
//! [`crate::browser::cdp::open_page`], checks the renderer's sandbox
//! (bn-1nz3), and only then hands the [`Cdp`] and the tab's session id to
//! [`Driver::new`], calls [`Driver::attach`], [`Driver::set_cookies`] (before
//! the first navigation, plan 9.1) and [`Driver::navigate`].
//!
//! ## Time
//!
//! Every deadline (a reply, a load, network quiet) is read from the engine's
//! [`SharedClock`], never the wall clock. The driver runs its own loop over
//! [`Cdp::next_message`]: one look blocks for at most [`Pace::wait`], and a
//! look that brought nothing calls [`Pace::idle`]. In production that hook
//! does nothing (the time really passed); a test advances a virtual clock
//! there, so a 30 s timeout costs a few hundred short looks.
//!
//! A reply that does not come within [`DriverConfig::call_timeout`] ends the
//! browser: `Browser.close` is sent, the owner's [`Driver::on_end`] hook runs
//! (it ends the process group), and every later call is
//! [`DriverError::Ended`]. A load event that does not come is page behaviour,
//! not a failure: [`Navigation::loaded`] is false.
//!
//! ## Hostile input
//!
//! Everything the page sends back is the target's: DOM strings, URLs, dialog
//! text, request ids. Messages are bounded by [`crate::browser::cdp`]
//! ([`crate::browser::cdp::MAX_MESSAGE`]); here every string kept is
//! clipped, every list has a cap, the script's result is refused above
//! [`MAX_RESULT_BYTES`] before it is parsed, and a malformed message is
//! counted and skipped, never a panic. The page script runs in an isolated
//! world ([`WORLD`]): the page cannot change the functions it calls or read
//! its state. Selectors and fill values reach it as JSON arguments of
//! `Runtime.callFunctionOn`; nothing the page supplied is evaluated as code.
//! A JavaScript dialog (`alert`, `confirm`, `beforeunload`) is dismissed at
//! once, so it cannot hold a call until it times out.
//!
//! Owner: bn-2x2x (M4, notes/m4-layout.md). Read by bn-1gy3 (exploration,
//! through [`PageDriver`]) and bn-11yf (the browser crawl).

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::browser::cdp::{Cdp, CdpError};
use crate::clock::SharedClock;

/// The page script, sent unchanged with `Runtime.callFunctionOn`.
pub const SCRIPT: &str = include_str!("driver.js");

/// The byte budget the script keeps its `elements` and `routes` results
/// under (`BUDGET` in `driver.js`).
pub const SCRIPT_BUDGET: usize = 200_000;

/// The largest script result read (UTF-8 bytes); a larger one is
/// [`DriverError::TooLarge`] and is not parsed.
pub const MAX_RESULT_BYTES: usize = 256 * 1024;

/// Interactive elements kept from one page (`MAX_ELEMENTS` in `driver.js`).
pub const MAX_ELEMENTS: usize = 500;

/// Same-origin links kept from one page (`MAX_LINKS` in `driver.js`).
pub const MAX_LINKS: usize = 500;

/// Characters kept of a label.
pub const MAX_LABEL: usize = 200;
/// Characters of the text the avoid matcher reads for one element or link
/// (`label_full`); more is `label_cut`, which the crawl refuses.
pub const MAX_MATCH: usize = 16 * 1024;

/// Bytes of a selector; a longer one is not used.
pub const MAX_SELECTOR: usize = 512;

/// Characters kept of a link's or form's address.
pub const MAX_HREF: usize = 2048;

/// Bytes of a value typed by [`Driver::fill`].
pub const MAX_FILL: usize = 4096;

/// Characters kept of a URL from a browser event, and the longest URL
/// [`Driver::navigate`] sends.
pub const MAX_URL: usize = 8192;

/// Requests tracked in flight at once; past it the page is busy until the
/// next navigation (see [`Driver::wait_quiet`]).
pub const MAX_IN_FLIGHT: usize = 4096;

/// Bytes of a request id or frame id; a longer one is not tracked.
pub const MAX_ID: usize = 128;

/// Route changes kept between two [`Driver::take_activity`] calls.
pub const MAX_ROUTE_CHANGES: usize = 256;

/// Cookies one [`Driver::set_cookies`] call puts in.
pub const MAX_COOKIES: usize = 512;

/// Characters kept of an error text from the browser.
pub const MAX_ERROR_TEXT: usize = 512;

/// The name of the isolated world the page script runs in.
pub const WORLD: &str = "teapot-crawl";

/// Resource types that stay open by design: counted as requests, never as
/// in flight, or a page with a live stream would never be quiet.
const LONG_LIVED: &[&str] = &["EventSource", "WebSocket"];

/// The first `max` characters of `s`: a field of a crawled page (an
/// element, a link, a route), kept as captured data, not a message.
fn cap(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// A text for an error: whole, cut, or withheld when it is long and could
/// hide a credential (bn-13yf: never cut before the record).
fn clip(s: &str, max: usize) -> String {
    teapot_core::redact::cut_for_message(s, max)
}

/// How the driver waits for the browser.
pub struct Pace {
    /// How long one look for a message blocks (real time). Deadlines are
    /// still read from the clock after every look.
    pub wait: Duration,
    /// Called after a look that brought nothing. Production: nothing (the
    /// time passed). Tests: advance a virtual clock.
    pub idle: Box<dyn FnMut() + Send>,
}

impl Pace {
    /// One look in production.
    pub const REAL_WAIT: Duration = Duration::from_millis(20);

    /// The production pace: looks of [`Pace::REAL_WAIT`], nothing on idle.
    #[must_use]
    pub fn real() -> Self {
        Self {
            wait: Self::REAL_WAIT,
            idle: Box::new(|| {}),
        }
    }
}

impl fmt::Debug for Pace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pace")
            .field("wait", &self.wait)
            .finish_non_exhaustive()
    }
}

/// The driver's deadlines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverConfig {
    /// How long one CDP reply may take before the browser is ended.
    pub call_timeout: Duration,
    /// How long [`Driver::navigate`] waits for the load event.
    pub load_timeout: Duration,
}

impl Default for DriverConfig {
    fn default() -> Self {
        Self {
            call_timeout: Duration::from_secs(10),
            load_timeout: Duration::from_secs(30),
        }
    }
}

/// A driver call failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DriverError {
    /// No reply in time; the browser was ended.
    #[error("the browser did not answer {method} in time; it was ended")]
    Timeout {
        /// The command.
        method: String,
    },
    /// The browser closed the `DevTools` pipe (it exited).
    #[error("the browser closed the DevTools pipe")]
    Closed,
    /// The driver ended the browser earlier.
    #[error("the browser was ended after an earlier failure")]
    Ended,
    /// The page's renderer crashed or the tab went away.
    #[error("the page is gone: {0}")]
    PageGone(String),
    /// The browser answered with an error.
    #[error("{method} failed: {message}")]
    Failed {
        /// The command.
        method: String,
        /// The browser's error, clipped.
        message: String,
    },
    /// A reply did not have the expected shape.
    #[error("{method} gave an unexpected reply: {why}")]
    BadReply {
        /// The command.
        method: String,
        /// What was wrong.
        why: String,
    },
    /// The page script threw.
    #[error("the page script ({op}) threw: {message}")]
    Script {
        /// The script operation.
        op: String,
        /// The exception text, clipped.
        message: String,
    },
    /// Something was over its bound.
    #[error("{what} is {len} bytes, over the limit of {limit}")]
    TooLarge {
        /// What.
        what: &'static str,
        /// Its size (bytes or count).
        len: usize,
        /// The bound.
        limit: usize,
    },
    /// An element could not be used.
    #[error("{problem} ({selector})")]
    Element {
        /// The selector, clipped.
        selector: String,
        /// Why.
        problem: ElementProblem,
    },
    /// [`Driver::set_cookies`] after the first navigation.
    #[error("cookies go into the browser before the first navigation")]
    CookiesAfterNavigation,
    /// Writing to the pipe failed.
    #[error("writing to the DevTools pipe failed: {0}")]
    Write(String),
}

/// Why an element could not be clicked, filled or submitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ElementProblem {
    /// No element matches.
    #[error("no element matches the selector")]
    NotFound,
    /// The selector is empty, too long or not valid CSS.
    #[error("the selector is not usable")]
    BadSelector,
    /// It has no box on the page.
    #[error("the element is not visible")]
    NotVisible,
    /// It takes no typed value (a button, a file input, disabled).
    #[error("the element takes no typed value")]
    NotFillable,
    /// A select without the given option.
    #[error("the select has no such option")]
    NoSuchOption,
    /// Neither a form nor inside one.
    #[error("the element is not a form or in one")]
    NotAForm,
}

impl ElementProblem {
    fn from_script(code: &str) -> Option<Self> {
        Some(match code {
            "not-found" => Self::NotFound,
            "bad-selector" => Self::BadSelector,
            "not-visible" => Self::NotVisible,
            "not-fillable" => Self::NotFillable,
            "no-such-option" => Self::NoSuchOption,
            "not-a-form" => Self::NotAForm,
            _ => return None,
        })
    }
}

/// What [`Driver::navigate`] saw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Navigation {
    /// The address asked for.
    pub url: String,
    /// The browser refused the navigation (`net::ERR_...`), clipped.
    pub error: Option<String>,
    /// The load event came in time (a same-document navigation has none
    /// and counts as loaded).
    pub loaded: bool,
}

/// What [`Driver::wait_quiet`] saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quiet {
    /// No request was in flight for the idle time.
    pub quiet: bool,
    /// How long the wait took (by the engine's clock).
    pub waited: Duration,
    /// Requests still in flight when it ended.
    pub in_flight: usize,
}

/// The kind of an interactive element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ElementKind {
    /// `<button>` or `[role=button]`.
    Button,
    /// `<a href>`.
    Link,
    /// `[role=tab]`.
    Tab,
    /// `[role=menuitem]`.
    MenuItem,
    /// `<input>` other than hidden.
    Input,
    /// `<select>`.
    Select,
    /// `<textarea>`.
    TextArea,
    /// `<form>`.
    Form,
}

impl ElementKind {
    fn from_script(kind: &str) -> Option<Self> {
        Some(match kind {
            "button" => Self::Button,
            "link" => Self::Link,
            "tab" => Self::Tab,
            "menuitem" => Self::MenuItem,
            "input" => Self::Input,
            "select" => Self::Select,
            "textarea" => Self::TextArea,
            "form" => Self::Form,
            _ => return None,
        })
    }
}

/// One interactive element, in document order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the flags mirror the script's element: state and each cut"
)]
pub struct Element {
    /// A CSS selector that matched exactly this element when listed: an id,
    /// a test id, a name, or the tag path.
    pub selector: String,
    /// What it is.
    pub kind: ElementKind,
    /// Its tag name.
    pub tag: String,
    /// Its label text (aria label, `<label>`, text, value, placeholder,
    /// title), whitespace collapsed, clipped.
    pub label: String,
    /// What the avoid matcher reads when it is more than the label: every
    /// text the element carries (aria label, `<label>`, text, value,
    /// placeholder, title, alt), at most [`MAX_MATCH`] characters. `None`
    /// when the label is all of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_full: Option<String>,
    /// Even `label_full` was cut: the element is not judged, so it is not
    /// tried (`label-too-long`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub label_cut: bool,
    /// An `aria-labelledby` id names no element: the label cannot be read in
    /// full, so the element is not tried (`label-unresolved`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub label_unresolved: bool,
    /// The address was longer than [`MAX_HREF`] and is cut here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub href_cut: bool,
    /// A form's action was longer than [`MAX_HREF`] and is cut here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub action_cut: bool,
    /// It has a box and is not hidden by CSS.
    pub visible: bool,
    /// It is disabled.
    pub disabled: bool,
    /// A link's resolved address.
    pub href: Option<String>,
    /// An input's type.
    pub input_type: Option<String>,
    /// The selector of the form it belongs to.
    pub form: Option<String>,
    /// It can submit a form whose selector could not be given (none, or over
    /// the cap), or names a `formaction` that cannot be read: it cannot be
    /// vetted, so it is never clicked.
    #[serde(default)]
    pub form_unresolved: bool,
    /// A submit control's own `formaction`, resolved (it replaces the
    /// form's action).
    pub form_action: Option<String>,
    /// A submit control's own `formmethod`.
    pub form_method: Option<String>,
    /// A form's resolved action.
    pub action: Option<String>,
    /// A form's method.
    pub method: Option<String>,
    /// A form's named controls, hidden ones too (at most
    /// [`MAX_CONTROLS`]); what a submit would send.
    #[serde(default)]
    pub controls: Vec<Control>,
    /// Controls were left out or cut (a cap): the form is not judged.
    #[serde(default)]
    pub controls_truncated: bool,
}

/// One named control of a form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Control {
    /// Its `name`.
    pub name: String,
    /// Its current value.
    pub value: String,
    /// An input's type, lower case; empty for a select or text area.
    #[serde(default)]
    pub r#type: String,
    /// A submit would send this pair: a disabled control, an unchecked box
    /// or radio, and a select with nothing chosen send nothing (the name
    /// still counts for the setting rule).
    #[serde(default = "sent")]
    pub sent: bool,
}

const fn sent() -> bool {
    true
}

/// What a form submit would send right now.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormRequest {
    /// The live action, resolved.
    pub action: String,
    /// The live method (empty: `get`).
    pub method: String,
    /// The live encoding: `application/x-www-form-urlencoded`,
    /// `multipart/form-data` or `text/plain` (empty: urlencoded).
    #[serde(default)]
    pub enctype: String,
    /// The successful controls, in order (a multiple select repeats its
    /// name).
    pub pairs: Vec<(String, String)>,
    /// A cap was hit (a long action, too many or too long pairs): the
    /// request cannot be judged.
    pub too_large: bool,
    /// Some control is `type=password` now, whatever its name.
    #[serde(default)]
    pub has_password: bool,
    /// Some entry is a file.
    #[serde(default)]
    pub has_file: bool,
}

/// Most controls of one form kept.
pub const MAX_CONTROLS: usize = 64;
/// Bytes of a control's name or value kept (longer: the form counts as cut).
pub const MAX_CONTROL_TEXT: usize = 256;

/// The interactive elements of the page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Elements {
    /// In document order.
    pub elements: Vec<Element>,
    /// Some were left out (a cap or the byte budget).
    pub truncated: bool,
}

/// A same-origin link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the flags mirror the script's link: each cut and the route kind"
)]
pub struct RouteLink {
    /// The resolved address.
    pub href: String,
    /// Its label text.
    pub label: String,
    /// More text than the label ([`Element::label_full`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_full: Option<String>,
    /// The text was cut ([`Element::label_cut`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub label_cut: bool,
    /// A label reference names nothing ([`Element::label_unresolved`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub label_unresolved: bool,
    /// The address was longer than [`MAX_HREF`] and is cut here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub href_cut: bool,
    /// Its `href` is a client-side hash route (`#/...` or `#!...`).
    pub hash_route: bool,
}

/// Where the page is and where its same-origin links lead.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Routes {
    /// `location.href`.
    pub location: String,
    /// Same-origin links, each address once, in document order.
    pub links: Vec<RouteLink>,
    /// Some were left out.
    pub truncated: bool,
    /// The batch ended at a cap with more links after it: ask again from
    /// this index ([`PageDriver::routes_from`]).
    #[serde(default)]
    pub next: Option<usize>,
}

/// How the main frame's address changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RouteChangeKind {
    /// A new document (`Page.frameNavigated`).
    Document,
    /// The same document: `history.pushState`, a hash change
    /// (`Page.navigatedWithinDocument`).
    WithinDocument,
}

/// One route change of the main frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteChange {
    /// The new address, clipped.
    pub url: String,
    /// How.
    pub kind: RouteChangeKind,
}

/// What happened since the last [`Driver::take_activity`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Activity {
    /// Requests the page started (redirects and streams included).
    pub requests: u64,
    /// Route changes of the main frame, oldest first.
    pub route_changes: Vec<RouteChange>,
    /// Route changes past [`MAX_ROUTE_CHANGES`], not kept.
    pub route_changes_dropped: u64,
    /// DOM mutation records since the page script was installed on this
    /// document or last read.
    pub dom_mutations: u64,
    /// JavaScript dialogs dismissed.
    pub dialogs: u64,
}

/// A cookie's `SameSite`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SameSite {
    /// `Strict`.
    Strict,
    /// `Lax`.
    Lax,
    /// `None`.
    None,
}

impl SameSite {
    const fn as_cdp(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::Lax => "Lax",
            Self::None => "None",
        }
    }
}

/// One cookie for [`Driver::set_cookies`].
///
/// Plain fields: the session's cookie type is bn-39r3's, and the crawl
/// converts it (`// bn-39r3` note in [`Driver::set_cookies`]). `Debug` never
/// shows the value.
#[derive(Clone, PartialEq, Eq)]
pub struct CookieParam {
    /// Name.
    pub name: String,
    /// Value (a credential: never logged).
    pub value: String,
    /// Domain (`.example.com` for a domain cookie, `example.com` for a
    /// host-only one).
    pub domain: String,
    /// Path.
    pub path: String,
    /// `Secure`.
    pub secure: bool,
    /// `HttpOnly`.
    pub http_only: bool,
    /// `SameSite`, if set.
    pub same_site: Option<SameSite>,
    /// Expiry in Unix seconds; `None` for a session cookie.
    pub expires: Option<i64>,
}

impl fmt::Debug for CookieParam {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookieParam")
            .field("name", &self.name)
            .field("value", &"<hidden>")
            .field("domain", &self.domain)
            .field("path", &self.path)
            .field("secure", &self.secure)
            .field("http_only", &self.http_only)
            .field("same_site", &self.same_site)
            .field("expires", &self.expires)
            .finish()
    }
}

/// What exploration needs from a page; [`Driver`] is the CDP one, and
/// bn-1gy3's tests give a fake.
pub trait PageDriver {
    /// Loads `url` in the tab.
    ///
    /// # Errors
    ///
    /// [`DriverError`] when the session fails.
    fn navigate(&mut self, url: &str) -> Result<Navigation, DriverError>;
    /// Waits until no request has been in flight for `idle`, for at most
    /// `max`.
    ///
    /// # Errors
    ///
    /// [`DriverError`] when the session fails.
    fn wait_quiet(&mut self, idle: Duration, max: Duration) -> Result<Quiet, DriverError>;
    /// The page's interactive elements.
    ///
    /// # Errors
    ///
    /// [`DriverError`] when the session or the script fails.
    fn interactive_elements(&mut self) -> Result<Elements, DriverError>;
    /// The current location and the same-origin links.
    ///
    /// # Errors
    ///
    /// [`DriverError`] when the session or the script fails.
    fn routes(&mut self) -> Result<Routes, DriverError>;

    /// The forms of the page as destinations to judge, from index `start`
    /// (the batch before ended at `next`): each one's address and all the
    /// text it and its controls carry. A driver that does not read forms
    /// answers nothing.
    ///
    /// # Errors
    /// As [`PageDriver::routes`].
    fn forms_from(&mut self, _start: usize) -> Result<Routes, DriverError> {
        Ok(Routes::default())
    }

    /// The batch of links from index `start` of the page's links (the
    /// batch before ended at `next`). A driver without batches answers its
    /// one batch for `0` and nothing after.
    ///
    /// # Errors
    /// As [`PageDriver::routes`].
    fn routes_from(&mut self, start: usize) -> Result<Routes, DriverError> {
        if start == 0 {
            self.routes()
        } else {
            Ok(Routes::default())
        }
    }
    /// Clicks the element.
    ///
    /// # Errors
    ///
    /// [`DriverError::Element`] when it cannot be clicked; others when the
    /// session fails.
    fn click(&mut self, selector: &str) -> Result<(), DriverError>;
    /// Puts `value` in the element (types it, picks the option, or clicks
    /// a checkbox or radio).
    ///
    /// # Errors
    ///
    /// [`DriverError::Element`] when it cannot be filled; others when the
    /// session fails.
    fn fill(&mut self, selector: &str, value: &str) -> Result<(), DriverError>;
    /// Submits the form that is or contains the element.
    ///
    /// # Errors
    ///
    /// [`DriverError::Element`] when there is no form; others when the
    /// session fails.
    fn submit(&mut self, selector: &str) -> Result<(), DriverError>;
    /// What submitting the form that is or contains the element would send
    /// now, after every fill and its handlers ran.
    ///
    /// # Errors
    ///
    /// [`DriverError::Element`] when there is no form; others when the
    /// session fails.
    fn form_request(&mut self, selector: &str) -> Result<FormRequest, DriverError>;
    /// Goes back one history entry; false when there is none.
    ///
    /// # Errors
    ///
    /// [`DriverError`] when the session fails.
    fn back(&mut self) -> Result<bool, DriverError>;
    /// Requests, route changes, DOM mutations and dialogs since the last
    /// call, and starts counting again.
    ///
    /// # Errors
    ///
    /// [`DriverError`] when the session or the script fails.
    fn take_activity(&mut self) -> Result<Activity, DriverError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    Live,
    Ended,
    Closed,
    Gone(String),
}

/// The CDP crawl driver for one tab.
pub struct Driver {
    cdp: Cdp,
    session: String,
    clock: SharedClock,
    pace: Pace,
    config: DriverConfig,
    on_end: Option<Box<dyn FnMut() + Send>>,
    state: State,
    main_frame: Option<String>,
    world: Option<i64>,
    navigated: bool,
    loads: u64,
    /// Requests in flight: id -> the loader (document) that made them.
    in_flight: BTreeMap<String, Option<String>>,
    saturated: bool,
    last_network: Duration,
    activity: Activity,
    bad_messages: u64,
    windows_closed: u64,
    /// bn-34q2l: a browser visit's watch (`Driver::watch`).
    watch: Option<super::watch::Watch>,
}

impl fmt::Debug for Driver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Driver")
            .field("session", &self.session)
            .field("state", &self.state)
            .field("in_flight", &self.in_flight.len())
            .finish_non_exhaustive()
    }
}

/// The browser's error text of a reply, clipped.
fn error_text(error: &Value) -> String {
    let text = error
        .get("message")
        .and_then(Value::as_str)
        .map_or_else(|| error.to_string(), str::to_owned);
    clip(&text, MAX_ERROR_TEXT)
}

/// A string field of `value` at `pointer`, if it is at most `max` bytes.
fn short_str<'a>(value: &'a Value, pointer: &str, max: usize) -> Option<&'a str> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .filter(|s| s.len() <= max)
}

#[derive(Deserialize)]
struct RawElements {
    #[serde(default)]
    elements: Vec<RawElement>,
    #[serde(default)]
    truncated: bool,
}

#[derive(Deserialize)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the flags mirror the script's element"
)]
struct RawElement {
    selector: String,
    kind: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    label: String,
    label_full: Option<String>,
    #[serde(default)]
    label_cut: bool,
    #[serde(default)]
    label_unresolved: bool,
    #[serde(default)]
    href_cut: bool,
    #[serde(default)]
    action_cut: bool,
    #[serde(default)]
    visible: bool,
    #[serde(default)]
    disabled: bool,
    href: Option<String>,
    input_type: Option<String>,
    form: Option<String>,
    #[serde(default)]
    form_unresolved: bool,
    form_action: Option<String>,
    form_method: Option<String>,
    action: Option<String>,
    method: Option<String>,
    #[serde(default)]
    controls: Vec<Control>,
    #[serde(default)]
    controls_truncated: bool,
}

#[derive(Deserialize)]
struct RawRoutes {
    #[serde(default)]
    location: String,
    #[serde(default)]
    links: Vec<RawLink>,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    next: Option<usize>,
}

#[derive(Deserialize)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the flags mirror the script's link: each cut and the route kind"
)]
struct RawLink {
    href: String,
    #[serde(default)]
    label: String,
    label_full: Option<String>,
    #[serde(default)]
    label_cut: bool,
    #[serde(default)]
    label_unresolved: bool,
    #[serde(default)]
    href_cut: bool,
    #[serde(default)]
    hash_route: bool,
}

/// Bounds the script's element list again: the caps, the lengths, the
/// kinds. An element whose selector is too long or whose kind is unknown is
/// dropped (and `truncated` set).
fn bound_elements(raw: RawElements) -> Elements {
    let mut truncated = raw.truncated || raw.elements.len() > MAX_ELEMENTS;
    let mut elements = Vec::new();
    for e in raw.elements.into_iter().take(MAX_ELEMENTS) {
        let Some(kind) = ElementKind::from_script(&e.kind) else {
            truncated = true;
            continue;
        };
        if e.selector.is_empty() || e.selector.len() > MAX_SELECTOR {
            truncated = true;
            continue;
        }
        let form = e.form.filter(|f| !f.is_empty() && f.len() <= MAX_SELECTOR);
        let mut controls_truncated = e.controls_truncated || e.controls.len() > MAX_CONTROLS;
        let controls: Vec<Control> = e
            .controls
            .into_iter()
            .take(MAX_CONTROLS)
            .filter(|c| {
                let ok = c.name.len() <= MAX_CONTROL_TEXT && c.value.len() <= MAX_CONTROL_TEXT;
                controls_truncated |= !ok;
                ok
            })
            .map(|mut c| {
                c.r#type = cap(&c.r#type, 32);
                c
            })
            .collect();
        let (label, label_full, label_cut) = bound_label(&e.label, e.label_full, e.label_cut);
        let href_cut = e.href_cut
            || e.href
                .as_ref()
                .is_some_and(|h| h.chars().count() > MAX_HREF);
        let action_cut = e.action_cut
            || e.action
                .as_ref()
                .is_some_and(|a| a.chars().count() > MAX_HREF);
        elements.push(Element {
            selector: e.selector,
            kind,
            tag: cap(&e.tag, 32),
            label,
            label_full,
            label_cut,
            label_unresolved: e.label_unresolved,
            href_cut,
            action_cut,
            visible: e.visible,
            disabled: e.disabled,
            href: e.href.map(|h| cap(&h, MAX_HREF)),
            input_type: e.input_type.map(|t| cap(&t, 32)),
            form,
            form_unresolved: e.form_unresolved,
            form_action: e.form_action.map(|a| cap(&a, MAX_HREF)),
            form_method: e.form_method.map(|m| cap(&m, 16)),
            action: e.action.map(|a| cap(&a, MAX_HREF)),
            method: e.method.map(|m| cap(&m, 16)),
            controls,
            controls_truncated,
        });
    }
    Elements {
        elements,
        truncated,
    }
}

/// The display label (at most [`MAX_LABEL`] characters), the text the avoid
/// matcher reads (at most [`MAX_MATCH`]) and whether text was cut on the way:
/// the script's own flag, or a text longer than the caps that it did not
/// send in full. A cut is never silent.
fn bound_label(label: &str, full: Option<String>, cut: bool) -> (String, Option<String>, bool) {
    let mut cut = cut;
    let shown = cap(label, MAX_LABEL);
    let full = if let Some(full) = full {
        cut |= full.chars().count() > MAX_MATCH;
        Some(cap(&full, MAX_MATCH))
    } else {
        // A label past its cap with no full text behind it.
        cut |= label.chars().count() > MAX_LABEL;
        None
    };
    (shown, full, cut)
}

fn bound_routes(raw: RawRoutes) -> Routes {
    let truncated = raw.truncated || raw.links.len() > MAX_LINKS;
    Routes {
        next: raw.next,
        location: cap(&raw.location, MAX_HREF),
        links: raw
            .links
            .into_iter()
            .take(MAX_LINKS)
            .map(|l| {
                let href_cut = l.href_cut || l.href.chars().count() > MAX_HREF;
                let (label, label_full, label_cut) =
                    bound_label(&l.label, l.label_full, l.label_cut);
                RouteLink {
                    href: cap(&l.href, MAX_HREF),
                    label,
                    label_full,
                    label_cut,
                    label_unresolved: l.label_unresolved,
                    href_cut,
                    hash_route: l.hash_route,
                }
            })
            .collect(),
        truncated,
    }
}

/// A viewport coordinate from the script: finite and inside a sane range.
fn coordinate(value: &Value, key: &str) -> Option<f64> {
    value
        .get(key)
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())
        .map(|v| v.clamp(0.0, 100_000.0))
}

impl Driver {
    /// A driver over `cdp` for the tab of `session` (from
    /// [`crate::browser::cdp::open_page`]). Nothing is sent until
    /// [`Driver::attach`].
    #[must_use]
    pub fn new(
        cdp: Cdp,
        session: String,
        clock: SharedClock,
        pace: Pace,
        config: DriverConfig,
    ) -> Self {
        let now = clock.monotonic();
        Self {
            cdp,
            session,
            clock,
            pace,
            config,
            on_end: None,
            state: State::Live,
            main_frame: None,
            world: None,
            navigated: false,
            loads: 0,
            in_flight: BTreeMap::new(),
            saturated: false,
            last_network: now,
            activity: Activity::default(),
            bad_messages: 0,
            windows_closed: 0,
            watch: None,
        }
    }

    /// Runs `hook` once when the driver ends the browser (after
    /// `Browser.close` is sent): the owner ends the process group there.
    #[must_use]
    pub fn on_end(mut self, hook: Box<dyn FnMut() + Send>) -> Self {
        self.on_end = Some(hook);
        self
    }

    /// Enables `Page` and `Network` events and reads the main frame.
    ///
    /// # Errors
    ///
    /// [`DriverError`] when the session fails.
    pub fn attach(&mut self) -> Result<(), DriverError> {
        self.call("Page.enable", &json!({}))?;
        self.call("Network.enable", &json!({"maxPostDataSize": 0}))?;
        let tree = self.call("Page.getFrameTree", &json!({}))?;
        let frame = short_str(&tree, "/frameTree/frame/id", MAX_ID).ok_or_else(|| {
            DriverError::BadReply {
                method: "Page.getFrameTree".to_owned(),
                why: "no main frame id".to_owned(),
            }
        })?;
        self.main_frame = Some(frame.to_owned());
        Ok(())
    }

    /// Puts `cookies` into the browser with `Network.setCookie`, one call
    /// each. Only before the first [`Driver::navigate`] (plan 9.1).
    ///
    /// # Errors
    ///
    /// [`DriverError::CookiesAfterNavigation`], [`DriverError::TooLarge`]
    /// past [`MAX_COOKIES`], [`DriverError::Failed`] for a cookie the
    /// browser refused (the message names the cookie, never its value).
    pub fn set_cookies(&mut self, cookies: &[CookieParam]) -> Result<(), DriverError> {
        // bn-39r3: the crawl (bn-11yf) converts the session jar's cookies
        // to `CookieParam` here, one for one.
        if self.navigated {
            return Err(DriverError::CookiesAfterNavigation);
        }
        if cookies.len() > MAX_COOKIES {
            return Err(DriverError::TooLarge {
                what: "the cookie list",
                len: cookies.len(),
                limit: MAX_COOKIES,
            });
        }
        for cookie in cookies {
            let mut params = json!({
                "name": cookie.name,
                "value": cookie.value,
                "domain": cookie.domain,
                "path": cookie.path,
                "secure": cookie.secure,
                "httpOnly": cookie.http_only,
            });
            if let Value::Object(map) = &mut params {
                if let Some(same_site) = cookie.same_site {
                    map.insert("sameSite".to_owned(), json!(same_site.as_cdp()));
                }
                if let Some(expires) = cookie.expires {
                    map.insert("expires".to_owned(), json!(expires));
                }
            }
            let reply = self
                .call("Network.setCookie", &params)
                .map_err(|e| match e {
                    // The browser's text may quote the value; name only.
                    DriverError::Failed { method, .. } => DriverError::Failed {
                        method,
                        message: format!("the browser refused cookie {}", clip(&cookie.name, 64)),
                    },
                    other => other,
                })?;
            if reply.get("success").and_then(Value::as_bool) == Some(false) {
                return Err(DriverError::Failed {
                    method: "Network.setCookie".to_owned(),
                    message: format!("the browser refused cookie {}", clip(&cookie.name, 64)),
                });
            }
        }
        Ok(())
    }

    /// Ends the browser: `Browser.close`, then the [`Driver::on_end`] hook.
    /// Every later call is [`DriverError::Ended`]. Runs once.
    pub fn end(&mut self) {
        if self.state == State::Ended {
            return;
        }
        self.cdp.close_browser();
        if let Some(hook) = self.on_end.as_mut() {
            hook();
        }
        self.state = State::Ended;
    }

    /// Whether the driver can still be used.
    #[must_use]
    pub fn is_live(&self) -> bool {
        self.state == State::Live
    }

    /// Messages from the browser that were not JSON, skipped.
    #[must_use]
    pub const fn bad_messages(&self) -> u64 {
        self.bad_messages
    }

    /// Requests in flight now.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.in_flight.len()
    }

    /// The `DevTools` client back, for the owner to close the browser.
    #[must_use]
    pub fn into_cdp(self) -> Cdp {
        self.cdp
    }

    fn live(&self) -> Result<(), DriverError> {
        match &self.state {
            State::Live => Ok(()),
            State::Ended => Err(DriverError::Ended),
            State::Closed => Err(DriverError::Closed),
            State::Gone(why) => Err(DriverError::PageGone(why.clone())),
        }
    }

    /// One look for a message, until `deadline` at most.
    fn next(&mut self, deadline: Duration) -> Result<Option<Value>, DriverError> {
        let left = deadline.saturating_sub(self.clock.monotonic());
        match self.cdp.next_message(self.pace.wait.min(left)) {
            Ok(Some(message)) => Ok(Some(message)),
            Ok(None) => {
                (self.pace.idle)();
                Ok(None)
            }
            Err(CdpError::BadMessage(_)) => {
                self.bad_messages += 1;
                Ok(None)
            }
            Err(CdpError::Write(e)) => {
                self.state = State::Closed;
                Err(DriverError::Write(e))
            }
            Err(_) => {
                self.state = State::Closed;
                Err(DriverError::Closed)
            }
        }
    }

    /// Sends `method` to the tab and waits for its reply, handling events
    /// meanwhile. No reply by the deadline ends the browser.
    fn call(&mut self, method: &str, params: &Value) -> Result<Value, DriverError> {
        self.live()?;
        let id = match self.cdp.send(method, params, Some(&self.session)) {
            Ok(id) => id,
            Err(e) => {
                self.state = State::Closed;
                return Err(match e {
                    CdpError::Write(why) => DriverError::Write(why),
                    _ => DriverError::Closed,
                });
            }
        };
        let deadline = self.clock.monotonic() + self.config.call_timeout;
        loop {
            if self.clock.monotonic() >= deadline {
                tracing::warn!(method, "the browser did not answer in time; ending it");
                self.end();
                return Err(DriverError::Timeout {
                    method: method.to_owned(),
                });
            }
            let Some(message) = self.next(deadline)? else {
                continue;
            };
            if message.get("id").and_then(Value::as_u64) == Some(id) {
                if let Some(error) = message.get("error") {
                    return Err(DriverError::Failed {
                        method: method.to_owned(),
                        message: error_text(error),
                    });
                }
                return Ok(message.get("result").cloned().unwrap_or(Value::Null));
            }
            self.handle(&message);
            self.live()?;
        }
    }

    /// A new page target opened by a page (`window.open`, `target=_blank`):
    /// closed at once, never driven (bn-11yf). Only seen when the owner
    /// turned target discovery on (`Target.setDiscoverTargets`).
    fn close_new_window(&mut self, params: &Value) {
        let info = params.get("targetInfo").unwrap_or(&Value::Null);
        if info.get("type").and_then(Value::as_str) != Some("page")
            || info.get("openerId").is_none()
        {
            return;
        }
        if let Some(target) = short_str(info, "/targetId", MAX_ID) {
            self.windows_closed = self.windows_closed.saturating_add(1);
            // Not waited for: the reply is ignored when it comes.
            let _ = self
                .cdp
                .send("Target.closeTarget", &json!({"targetId": target}), None);
        }
    }

    /// New windows the pages opened, closed at once.
    #[must_use]
    pub const fn windows_closed(&self) -> u64 {
        self.windows_closed
    }

    fn note_route(&mut self, url: String, kind: RouteChangeKind) {
        if self.activity.route_changes.len() >= MAX_ROUTE_CHANGES {
            self.activity.route_changes_dropped += 1;
        } else {
            self.activity.route_changes.push(RouteChange { url, kind });
        }
    }

    /// One event. Events of other sessions and replies to earlier commands
    /// are ignored.
    fn handle(&mut self, message: &Value) {
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            return;
        };
        let params = message.get("params").unwrap_or(&Value::Null);
        if message.get("sessionId").and_then(Value::as_str) != Some(self.session.as_str()) {
            if method == "Target.detachedFromTarget"
                && params.get("sessionId").and_then(Value::as_str) == Some(self.session.as_str())
            {
                self.state = State::Gone("the tab was detached".to_owned());
            }
            if method == "Target.targetCreated" && message.get("sessionId").is_none() {
                self.close_new_window(params);
            }
            return;
        }
        let now = self.clock.monotonic();
        if let Some(watch) = self.watch.as_mut() {
            watch.event(method, params, &self.clock);
        }
        match method {
            "Network.requestWillBeSent" => {
                self.activity.requests += 1;
                self.last_network = now;
                let kind = params.get("type").and_then(Value::as_str).unwrap_or("");
                if LONG_LIVED.contains(&kind) {
                    return;
                }
                if let Some(id) = short_str(params, "/requestId", MAX_ID) {
                    if self.in_flight.len() >= MAX_IN_FLIGHT && !self.in_flight.contains_key(id) {
                        self.saturated = true;
                    } else {
                        let loader = short_str(params, "/loaderId", MAX_ID)
                            .filter(|l| !l.is_empty())
                            .map(str::to_owned);
                        self.in_flight.insert(id.to_owned(), loader);
                    }
                }
            }
            "Network.loadingFinished" | "Network.loadingFailed" => {
                self.last_network = now;
                if let Some(id) = short_str(params, "/requestId", MAX_ID) {
                    self.in_flight.remove(id);
                }
            }
            "Page.loadEventFired" => self.loads += 1,
            "Page.frameNavigated" => {
                let frame = params.get("frame").unwrap_or(&Value::Null);
                if frame.get("parentId").is_some() {
                    return;
                }
                if let Some(id) = short_str(frame, "/id", MAX_ID) {
                    self.main_frame = Some(id.to_owned());
                }
                self.world = None;
                // bn-m7gj: a new document replaced the old one and its
                // frames. Their requests still in flight were cancelled, and
                // the browser sends no loadingFailed for them: forget them,
                // or every later page would be busy for ever.
                if let Some(loader) =
                    short_str(frame, "/loaderId", MAX_ID).filter(|l| !l.is_empty())
                {
                    self.in_flight
                        .retain(|_, of| of.as_deref().is_none_or(|of| of == loader));
                }
                let mut url = frame
                    .get("url")
                    .and_then(Value::as_str)
                    .map_or_default(|u| cap(u, MAX_URL));
                if let Some(fragment) = frame.get("urlFragment").and_then(Value::as_str) {
                    url.push_str(&cap(fragment, MAX_URL.saturating_sub(url.chars().count())));
                }
                self.note_route(url, RouteChangeKind::Document);
            }
            "Page.navigatedWithinDocument" => {
                let frame = params.get("frameId").and_then(Value::as_str);
                if frame.is_some() && frame == self.main_frame.as_deref() {
                    let url = params
                        .get("url")
                        .and_then(Value::as_str)
                        .map_or_default(|u| cap(u, MAX_URL));
                    self.note_route(url, RouteChangeKind::WithinDocument);
                }
            }
            "Page.javascriptDialogOpening" => {
                self.activity.dialogs += 1;
                // Not waited for: the reply is ignored when it comes.
                let _ = self.cdp.send(
                    "Page.handleJavaScriptDialog",
                    &json!({"accept": false}),
                    Some(&self.session),
                );
            }
            "Inspector.targetCrashed" => {
                self.state = State::Gone("the page's renderer crashed".to_owned());
            }
            "Inspector.detached" => {
                self.state = State::Gone("the tab was detached".to_owned());
            }
            _ => {}
        }
    }

    /// Handles events until `done` holds or `deadline` passes; true when
    /// `done` held.
    fn pump_until(
        &mut self,
        deadline: Duration,
        done: impl Fn(&Self) -> bool,
    ) -> Result<bool, DriverError> {
        loop {
            self.live()?;
            if done(self) {
                return Ok(true);
            }
            if self.clock.monotonic() >= deadline {
                return Ok(false);
            }
            if let Some(message) = self.next(deadline)? {
                self.handle(&message);
            }
        }
    }

    /// The isolated world on the current document, made (and the script's
    /// mutation observer installed) when there is none.
    fn world(&mut self) -> Result<i64, DriverError> {
        self.live()?;
        if let Some(id) = self.world {
            return Ok(id);
        }
        let frame = self
            .main_frame
            .clone()
            .ok_or_else(|| DriverError::BadReply {
                method: "Page.getFrameTree".to_owned(),
                why: "no main frame yet (call attach first)".to_owned(),
            })?;
        let made = self.call(
            "Page.createIsolatedWorld",
            &json!({"frameId": frame, "worldName": WORLD, "grantUniveralAccess": false}),
        )?;
        let id = made
            .get("executionContextId")
            .and_then(Value::as_i64)
            .ok_or_else(|| DriverError::BadReply {
                method: "Page.createIsolatedWorld".to_owned(),
                why: "no executionContextId".to_owned(),
            })?;
        self.world = Some(id);
        self.run_in(id, "install", &[])?;
        Ok(id)
    }

    /// Runs one script operation in the world `context`; its JSON result.
    fn run_in(&mut self, context: i64, op: &str, args: &[&str]) -> Result<Value, DriverError> {
        let mut arguments = vec![json!({"value": op})];
        arguments.extend(args.iter().map(|a| json!({"value": a})));
        let reply = self.call(
            "Runtime.callFunctionOn",
            &json!({
                "functionDeclaration": SCRIPT,
                "executionContextId": context,
                "arguments": arguments,
                "returnByValue": true,
                "awaitPromise": false,
                "silent": true,
            }),
        )?;
        if let Some(details) = reply.get("exceptionDetails") {
            let text = details
                .pointer("/exception/description")
                .or_else(|| details.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("an exception");
            return Err(DriverError::Script {
                op: op.to_owned(),
                message: clip(text, MAX_ERROR_TEXT),
            });
        }
        let text = reply
            .pointer("/result/value")
            .and_then(Value::as_str)
            .ok_or_else(|| DriverError::BadReply {
                method: "Runtime.callFunctionOn".to_owned(),
                why: format!("the {op} result is not a string"),
            })?;
        if text.len() > MAX_RESULT_BYTES {
            return Err(DriverError::TooLarge {
                what: "the page script's result",
                len: text.len(),
                limit: MAX_RESULT_BYTES,
            });
        }
        serde_json::from_str(text).map_err(|e| DriverError::BadReply {
            method: "Runtime.callFunctionOn".to_owned(),
            why: clip(&format!("the {op} result is not JSON: {e}"), MAX_ERROR_TEXT),
        })
    }

    /// Runs one script operation in the isolated world, making it again
    /// once when the browser no longer knows it (a navigation the events
    /// did not show yet).
    fn run(&mut self, op: &str, args: &[&str]) -> Result<Value, DriverError> {
        let context = self.world()?;
        match self.run_in(context, op, args) {
            Err(DriverError::Failed { message, .. }) if message.contains("context") => {
                self.world = None;
                let context = self.world()?;
                self.run_in(context, op, args)
            }
            other => other,
        }
    }

    /// Runs an element operation; a script `error` becomes
    /// [`DriverError::Element`].
    fn run_on(
        &mut self,
        op: &str,
        selector: &str,
        value: Option<&str>,
    ) -> Result<Value, DriverError> {
        let bad = |problem| DriverError::Element {
            selector: clip(selector, 128),
            problem,
        };
        if selector.is_empty() || selector.len() > MAX_SELECTOR {
            return Err(bad(ElementProblem::BadSelector));
        }
        let args: Vec<&str> = std::iter::once(selector).chain(value).collect();
        let result = self.run(op, &args)?;
        if let Some(code) = result.get("error").and_then(Value::as_str) {
            return Err(ElementProblem::from_script(code).map_or_else(
                || DriverError::BadReply {
                    method: "Runtime.callFunctionOn".to_owned(),
                    why: clip(&format!("the {op} result has error {code}"), MAX_ERROR_TEXT),
                },
                bad,
            ));
        }
        Ok(result)
    }

    fn mouse(&mut self, kind: &str, x: f64, y: f64) -> Result<(), DriverError> {
        self.call(
            "Input.dispatchMouseEvent",
            &json!({"type": kind, "x": x, "y": y, "button": "left", "buttons": 1, "clickCount": 1}),
        )
        .map(drop)
    }
}

// ---- bn-32o40, bn-34q2l: what a browser visit adds -----------------------------------

impl Driver {
    /// Starts the visit's watch ([`super::watch`]): `Runtime.enable`, the
    /// frame tree, and, with `binding`, the sentinel binding installed in
    /// every frame's main world and in the verifier's isolated world
    /// ([`super::watch::VERIFIER_WORLD`]). Call it after
    /// [`Driver::attach`] and before the first navigation.
    ///
    /// # Errors
    ///
    /// [`DriverError`] when the session fails.
    pub fn watch(
        &mut self,
        binding: Option<&str>,
        max_calls: usize,
        max_arg_bytes: usize,
    ) -> Result<(), DriverError> {
        self.watch = Some(super::watch::Watch::new(
            binding,
            max_calls,
            max_arg_bytes,
            self.clock.monotonic(),
        ));
        let tree = self.call("Page.getFrameTree", &json!({}))?;
        if let (Some(watch), Some(tree)) = (self.watch.as_mut(), tree.get("frameTree")) {
            watch.frame_tree(tree, None);
        }
        // Each context the page has now, and each it makes later, is
        // described by `Runtime.executionContextCreated`.
        self.call("Runtime.enable", &json!({}))?;
        if let Some(name) = binding {
            self.call("Runtime.addBinding", &json!({"name": name}))?;
            self.call(
                "Runtime.addBinding",
                &json!({"name": name, "executionContextName": super::watch::VERIFIER_WORLD}),
            )?;
        }
        Ok(())
    }

    /// Marks where the visit's time is counted from (`BindingCall::at_ms`).
    pub fn watch_from_now(&mut self) {
        let now = self.clock.monotonic();
        if let Some(watch) = self.watch.as_mut() {
            watch.start_at(now);
        }
    }

    /// Handles events for `pause` (by the engine clock), as a `wait`
    /// action.
    ///
    /// # Errors
    ///
    /// [`DriverError`] when the session fails.
    pub fn pause(&mut self, pause: Duration) -> Result<(), DriverError> {
        self.live()?;
        let deadline = self.clock.monotonic() + pause;
        self.pump_until(deadline, |_| false).map(drop)
    }

    /// Calls the sentinel binding once with `arg` from a new isolated
    /// world of the visit's own ([`super::watch::VERIFIER_WORLD`]) on the
    /// top frame, then handles events until the browser reports the call
    /// or `wait` passes. True when it was reported.
    ///
    /// # Errors
    ///
    /// [`DriverError`] when there is no watch with a binding, the world
    /// cannot be made, the call throws, or the session fails.
    pub fn call_from_verifier(&mut self, arg: &str, wait: Duration) -> Result<bool, DriverError> {
        let name = self
            .watch
            .as_ref()
            .and_then(|w| w.binding().map(str::to_owned))
            .ok_or_else(|| DriverError::BadReply {
                method: "Runtime.addBinding".to_owned(),
                why: "no sentinel binding is installed".to_owned(),
            })?;
        let frame = self
            .main_frame
            .clone()
            .ok_or_else(|| DriverError::BadReply {
                method: "Page.getFrameTree".to_owned(),
                why: "no main frame".to_owned(),
            })?;
        let made = self.call(
            "Page.createIsolatedWorld",
            &json!({
                "frameId": frame,
                "worldName": super::watch::VERIFIER_WORLD,
                "grantUniveralAccess": false,
            }),
        )?;
        let context = made
            .get("executionContextId")
            .and_then(Value::as_i64)
            .ok_or_else(|| DriverError::BadReply {
                method: "Page.createIsolatedWorld".to_owned(),
                why: "no executionContextId".to_owned(),
            })?;
        let before = self
            .watch
            .as_ref()
            .map_or(0, super::watch::Watch::verifier_calls);
        if let Some(watch) = self.watch.as_mut() {
            watch.verifier_context(context);
        }
        let reply = self.call(
            "Runtime.callFunctionOn",
            &json!({
                "functionDeclaration": "function (name, arg) { globalThis[name](arg); return true; }",
                "executionContextId": context,
                "arguments": [{"value": name}, {"value": arg}],
                "returnByValue": true,
                "awaitPromise": false,
                "silent": true,
            }),
        )?;
        if let Some(details) = reply.get("exceptionDetails") {
            let text = details
                .pointer("/exception/description")
                .or_else(|| details.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("an exception");
            return Err(DriverError::Script {
                op: "verifier-call".to_owned(),
                message: clip(text, MAX_ERROR_TEXT),
            });
        }
        let deadline = self.clock.monotonic() + wait;
        self.pump_until(deadline, |d| {
            d.watch
                .as_ref()
                .is_some_and(|w| w.verifier_calls() > before)
        })
    }

    /// The watch, taken (what it saw so far).
    pub const fn take_watch(&mut self) -> Option<super::watch::Watch> {
        self.watch.take()
    }
}

impl PageDriver for Driver {
    /// `Page.navigate`, then the load event for at most
    /// [`DriverConfig::load_timeout`].
    fn navigate(&mut self, url: &str) -> Result<Navigation, DriverError> {
        self.live()?;
        if url.len() > MAX_URL {
            return Err(DriverError::TooLarge {
                what: "the address",
                len: url.len(),
                limit: MAX_URL,
            });
        }
        self.navigated = true;
        self.saturated = false;
        self.world = None;
        let before = self.loads;
        let reply = self.call("Page.navigate", &json!({"url": url}))?;
        let error = reply
            .get("errorText")
            .and_then(Value::as_str)
            .filter(|e| !e.is_empty())
            .map(|e| clip(e, MAX_ERROR_TEXT));
        if error.is_some() {
            return Ok(Navigation {
                url: url.to_owned(),
                error,
                loaded: false,
            });
        }
        // No loader: a same-document navigation, which fires no load event.
        if reply.get("loaderId").is_none() {
            return Ok(Navigation {
                url: url.to_owned(),
                error: None,
                loaded: true,
            });
        }
        let deadline = self.clock.monotonic() + self.config.load_timeout;
        let loaded = self.pump_until(deadline, |d| d.loads > before)?;
        Ok(Navigation {
            url: url.to_owned(),
            error: None,
            loaded,
        })
    }

    /// Quiet is no request in flight for `idle`, counted from the later of
    /// the call and the last network event: a call always waits at least
    /// `idle`. Streams (`EventSource`, `WebSocket`) are not counted, nor are
    /// the requests of a document the main frame has replaced (the browser
    /// cancels them without a `loadingFailed`; bn-m7gj). Past
    /// [`MAX_IN_FLIGHT`] tracked requests the page is not quiet again until
    /// the next navigation. `Quiet::quiet` is false when `max` ran out.
    fn wait_quiet(&mut self, idle: Duration, max: Duration) -> Result<Quiet, DriverError> {
        self.live()?;
        let start = self.clock.monotonic();
        let deadline = start + max;
        let quiet = self.pump_until(deadline, |d| {
            let now = d.clock.monotonic();
            d.in_flight.is_empty()
                && !d.saturated
                && now.saturating_sub(d.last_network.max(start)) >= idle
        })?;
        Ok(Quiet {
            quiet,
            waited: self.clock.monotonic().saturating_sub(start),
            in_flight: self.in_flight.len(),
        })
    }

    fn interactive_elements(&mut self) -> Result<Elements, DriverError> {
        let value = self.run("elements", &[])?;
        let raw: RawElements =
            serde_json::from_value(value).map_err(|e| DriverError::BadReply {
                method: "Runtime.callFunctionOn".to_owned(),
                why: clip(&format!("the elements result: {e}"), MAX_ERROR_TEXT),
            })?;
        Ok(bound_elements(raw))
    }

    fn routes(&mut self) -> Result<Routes, DriverError> {
        self.routes_from(0)
    }

    fn forms_from(&mut self, start: usize) -> Result<Routes, DriverError> {
        let value = self.run("forms", &[&start.to_string()])?;
        let raw: RawRoutes = serde_json::from_value(value).map_err(|e| DriverError::BadReply {
            method: "Runtime.callFunctionOn".to_owned(),
            why: clip(&format!("the forms result: {e}"), MAX_ERROR_TEXT),
        })?;
        Ok(bound_routes(raw))
    }

    fn routes_from(&mut self, start: usize) -> Result<Routes, DriverError> {
        let value = self.run("routes", &[&start.to_string()])?;
        let raw: RawRoutes = serde_json::from_value(value).map_err(|e| DriverError::BadReply {
            method: "Runtime.callFunctionOn".to_owned(),
            why: clip(&format!("the routes result: {e}"), MAX_ERROR_TEXT),
        })?;
        Ok(bound_routes(raw))
    }

    /// Scrolls the element into view and clicks its centre with trusted
    /// mouse events (`Input.dispatchMouseEvent`).
    fn click(&mut self, selector: &str) -> Result<(), DriverError> {
        let point = self.run_on("point", selector, None)?;
        let (Some(x), Some(y)) = (coordinate(&point, "x"), coordinate(&point, "y")) else {
            return Err(DriverError::BadReply {
                method: "Runtime.callFunctionOn".to_owned(),
                why: "the point result has no coordinates".to_owned(),
            });
        };
        self.mouse("mouseMoved", x, y)?;
        self.mouse("mousePressed", x, y)?;
        self.mouse("mouseReleased", x, y)
    }

    /// A text field is focused, its content selected, and `value` typed
    /// over it with `Input.insertText` (an empty value leaves it as it
    /// is); a select gets the option whose value or text is `value`; a
    /// checkbox or radio is clicked.
    fn fill(&mut self, selector: &str, value: &str) -> Result<(), DriverError> {
        if value.len() > MAX_FILL {
            return Err(DriverError::TooLarge {
                what: "the fill value",
                len: value.len(),
                limit: MAX_FILL,
            });
        }
        let result = self.run_on("fill", selector, Some(value))?;
        match result.get("mode").and_then(Value::as_str) {
            Some("done") => Ok(()),
            Some("click") => self.click(selector),
            Some("type") => {
                if !value.is_empty() {
                    self.call("Input.insertText", &json!({"text": value}))?;
                }
                Ok(())
            }
            _ => Err(DriverError::BadReply {
                method: "Runtime.callFunctionOn".to_owned(),
                why: "the fill result has no mode".to_owned(),
            }),
        }
    }

    fn form_request(&mut self, selector: &str) -> Result<FormRequest, DriverError> {
        let raw = self.run_on("form-request", selector, None)?;
        let mut request: FormRequest =
            serde_json::from_value(raw).map_err(|e| DriverError::BadReply {
                method: "Runtime.callFunctionOn".to_owned(),
                why: clip(&e.to_string(), MAX_ERROR_TEXT),
            })?;
        if request.pairs.len() > MAX_CONTROLS {
            request.pairs.truncate(MAX_CONTROLS);
            request.too_large = true;
        }
        Ok(request)
    }

    /// `form.requestSubmit()` on the form that is or holds the element.
    fn submit(&mut self, selector: &str) -> Result<(), DriverError> {
        self.run_on("submit", selector, None).map(drop)
    }

    /// `Page.navigateToHistoryEntry` with the entry before the current one.
    fn back(&mut self) -> Result<bool, DriverError> {
        let history = self.call("Page.getNavigationHistory", &json!({}))?;
        let current = history.get("currentIndex").and_then(Value::as_u64);
        let Some(previous) = current.and_then(|c| c.checked_sub(1)) else {
            return Ok(false);
        };
        let entry = usize::try_from(previous)
            .ok()
            .and_then(|i| history.get("entries")?.get(i))
            .and_then(|e| e.get("id"))
            .and_then(Value::as_i64)
            .ok_or_else(|| DriverError::BadReply {
                method: "Page.getNavigationHistory".to_owned(),
                why: "no entry before the current one".to_owned(),
            })?;
        self.world = None;
        self.call("Page.navigateToHistoryEntry", &json!({"entryId": entry}))?;
        Ok(true)
    }

    fn take_activity(&mut self) -> Result<Activity, DriverError> {
        let counted = self.run("mutations", &[])?;
        let mut activity = std::mem::take(&mut self.activity);
        activity.dom_mutations = counted
            .get("mutations")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        Ok(activity)
    }
}
