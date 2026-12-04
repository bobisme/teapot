//! HTML (plan 5.3, 9.1, 9.8): the one parser wrapper, over `scraper`
//! (html5ever), with caps; captured HTML is hostile.
//!
//! Gives links (`a[href]`, `area[href]`, `link[href]` with rel,
//! `iframe`/`frame` `src`, `script[src]`, meta refresh, `form[action]`)
//! resolved against the base URL and `<base href>` with the `url` crate,
//! only `http` and `https` (so `javascript:`, `data:`, `mailto:` and the
//! rest are dropped and counted); forms (method, action, enctype, fields
//! with type, name, value, required, options, hidden flag) with a typed
//! dummy-value plan ([`Form::dummy_plan`]); and lookup by CSS selector
//! ([`Document::select`], `input[name=x]`) or by input name
//! ([`Document::field_values`]) for correlation and CSRF discovery. Nothing
//! else in teapot names `scraper` or `html5ever`, and no type of theirs is
//! in this API, so the parser can be swapped. Lua's `t.html` (bn-hpz2) reads
//! pages through [`Query`] and [`Document::query`] (`html/query.rs`): a
//! selector subset matched in work counted in steps, with node handles
//! instead of copies.
//! Fuzz target: `fuzz/fuzz_targets/html.rs`.
//!
//! # Caps ([`Limits`])
//!
//! No cap fails. The attribute cap neutralises (the tag becomes text, the
//! page goes on, [`Stats::neutralized_tags`] counts it); every other cap
//! cuts: the page is read up to the cap and the result says where and why
//! it was cut ([`Cut`]).
//!
//! | Cap | Default | What it bounds |
//! |---|---|---|
//! | `max_bytes` | 4 MiB | bytes handed to the parser (a 20 MB page is parsed up to here) |
//! | `max_depth` | 256 | element nesting; html5ever's scope scans walk its open-element stack |
//! | `max_nodes` | 250,000 | nodes created, so time and memory are linear in a bounded count |
//! | `max_attributes_per_tag` | 256 | html5ever's duplicate-attribute check is quadratic per tag; a pre-scan finds every tag that may pass the cap and feeds its `<` as `&lt;`, so it becomes text and the page goes on (`html/scan.rs`, which says why that stays sound) |
//! | `max_neutralized_tags` | 1,000 | tags neutralised that way; past it the page is cut |
//! | `max_parse_errors` | 50,000 | html5ever's costly paths (a whole-stack scope scan for an end tag that matches nothing, which makes no node) are error paths |
//! | `max_links`, `max_forms`, `max_fields_per_form`, `max_options_per_select`, `max_selected` | 10,000; 256; 1,000; 1,000; 1,000 | what is returned |
//!
//! Depth and node caps are enforced by a wrapper around scraper's tree sink
//! (`html/sink.rs`): the first insertion past a cap freezes the tree (later
//! mutations are dropped) and the input stops at the end of the 1 KiB
//! chunk being parsed. So the work after a cap is at most one chunk, and
//! the work before it is linear in the nodes and bytes under the caps.
//! Nothing recurses over the tree: every walk is an iterator.
//!
//! # Values that are secrets
//!
//! Hidden fields carry CSRF tokens, view states and other session-bound
//! values; password fields can carry a pre-filled password. [`Field`] and
//! [`PlannedField`] print such values as `<N bytes>` in `Debug`, so a stray
//! `{:?}` in a log does not leak them. The strings themselves are plain: a
//! caller that stores or prints them (`params list`, audit rows, macro
//! files) masks them as it masks any credential (`notes/m4-layout.md` rule 6).
//!
//! # Not here
//!
//! The body arrives decoded (content encoding) and is read as UTF-8, with
//! invalid bytes replaced. `<noscript>` content is parsed as markup
//! (scripting off), so its fallback links are found. `formaction` and
//! `formmethod` on submit buttons, `<img>` sources and `srcset` are not
//! links here. Scope and destructive-link avoidance are the frontier's
//! (bn-3n26).
//!
//! Owner: bn-4914 (M4, notes/m4-layout.md).

mod forms;
mod links;
mod names;
mod query;
mod scan;
mod sink;
mod tail_scan;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fmt;
use std::rc::Rc;

use html5ever::tendril::{StrTendril, TendrilSink};
use html5ever::tree_builder::TreeBuilderOpts;
use html5ever::{ParseOpts, parse_document};
use scraper::{ElementRef, Html, Node, Selector};
use thiserror::Error;

pub use url::Url;

pub use query::{
    Found, MAX_COMPOUNDS, MAX_DOCUMENT_STEPS, MAX_HTML_BYTES, MAX_PARTS, MAX_QUERY_STEPS,
    MAX_SELECTORS, NodeHandle, Query, SelectorError, WorkExhausted,
};
use sink::{CappedSink, Handle, Shared};

/// Default for [`Limits::max_bytes`]: 4 MiB.
pub const DEFAULT_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Default for [`Limits::max_depth`] (Chromium's parser stops nesting at 512).
pub const DEFAULT_MAX_DEPTH: usize = 256;
/// Default for [`Limits::max_nodes`].
pub const DEFAULT_MAX_NODES: usize = 250_000;
/// Default for [`Limits::max_attributes_per_tag`].
pub const DEFAULT_MAX_ATTRIBUTES_PER_TAG: usize = 256;
/// Default for [`Limits::max_parse_errors`].
pub const DEFAULT_MAX_PARSE_ERRORS: usize = 50_000;
/// Default for [`Limits::max_neutralized_tags`].
pub const DEFAULT_MAX_NEUTRALIZED_TAGS: usize = 1_000;
/// Refused destinations kept from the links past the cap of one page; more
/// leaves the page's link evidence incomplete.
pub const MAX_LINK_REFUSALS: usize = 4096;
/// Default for [`Limits::max_links`].
pub const DEFAULT_MAX_LINKS: usize = 10_000;
/// Default for [`Limits::max_forms`].
pub const DEFAULT_MAX_FORMS: usize = 256;
/// Default for [`Limits::max_fields_per_form`].
pub const DEFAULT_MAX_FIELDS_PER_FORM: usize = 1_000;
/// Default for [`Limits::max_options_per_select`].
pub const DEFAULT_MAX_OPTIONS_PER_SELECT: usize = 1_000;
/// Default for [`Limits::max_selected`].
pub const DEFAULT_MAX_SELECTED: usize = 1_000;

/// A hard ceiling on [`Limits::max_bytes`] whatever the caller asks:
/// html5ever's string buffers hold at most 4 GiB, and nothing in teapot
/// needs a page this large.
pub const HARD_MAX_BYTES: usize = 64 * 1024 * 1024;
/// A URL attribute longer than this is not a link (counted as invalid).
pub const MAX_URL_BYTES: usize = 16 * 1024;
/// A CSS selector longer than this is refused by [`Document::select`].
pub const MAX_SELECTOR_BYTES: usize = 1024;
/// Text returned per element by [`Document::select`] and per option label.
pub const MAX_TEXT_BYTES: usize = 64 * 1024;

/// Input is handed to html5ever in chunks of this size; after a cap the
/// parser stops at the end of the current chunk. Small, because html5ever
/// keeps building (into the frozen sink) until the chunk ends: one chunk
/// holds at most `CHUNK_BYTES / 3` tags, and each can make at most about
/// `max_depth` nodes (reconstructed formatting elements), so the work after
/// a cap is a constant, not a share of the page.
const CHUNK_BYTES: usize = 1024;

/// The most nodes html5ever can make after a cap, in the rest of a chunk
/// (see [`CHUNK_BYTES`]); the tests hold the parser to it.
#[cfg(test)]
const fn post_cap_nodes(max_depth: usize) -> usize {
    let tags = CHUNK_BYTES / 3;
    tags * (max_depth + tags)
}

/// The caps of one parse. [`Limits::default`] is what the crawler uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Bytes of the body parsed; the rest is ignored and the result is cut.
    pub max_bytes: usize,
    /// Deepest element nesting (the document is depth 0, `<html>` 1).
    pub max_depth: usize,
    /// Nodes (elements, comments) created by the parser.
    pub max_nodes: usize,
    /// Attributes in one tag (an upper bound, see `html/scan.rs`).
    pub max_attributes_per_tag: usize,
    /// Parse errors (html5ever's costly paths are its error paths).
    pub max_parse_errors: usize,
    /// Tags neutralised for the attribute cap before the page is cut.
    pub max_neutralized_tags: usize,
    /// Links returned by [`Document::links`].
    pub max_links: usize,
    /// Forms returned by [`Document::forms`].
    pub max_forms: usize,
    /// Fields kept per form.
    pub max_fields_per_form: usize,
    /// Options kept per `<select>`.
    pub max_options_per_select: usize,
    /// Elements returned by [`Document::select`] and values by
    /// [`Document::field_values`].
    pub max_selected: usize,
}

impl Limits {
    /// The defaults (module docs, "Caps").
    pub const DEFAULT: Self = Self {
        max_bytes: DEFAULT_MAX_BYTES,
        max_depth: DEFAULT_MAX_DEPTH,
        max_nodes: DEFAULT_MAX_NODES,
        max_attributes_per_tag: DEFAULT_MAX_ATTRIBUTES_PER_TAG,
        max_parse_errors: DEFAULT_MAX_PARSE_ERRORS,
        max_neutralized_tags: DEFAULT_MAX_NEUTRALIZED_TAGS,
        max_links: DEFAULT_MAX_LINKS,
        max_forms: DEFAULT_MAX_FORMS,
        max_fields_per_form: DEFAULT_MAX_FIELDS_PER_FORM,
        max_options_per_select: DEFAULT_MAX_OPTIONS_PER_SELECT,
        max_selected: DEFAULT_MAX_SELECTED,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Which cap cut the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CutReason {
    /// The body is longer than [`Limits::max_bytes`].
    Bytes,
    /// An element would have been nested deeper than [`Limits::max_depth`].
    Depth,
    /// The parser would have created more than [`Limits::max_nodes`] nodes.
    Nodes,
    /// A tag may carry more than [`Limits::max_attributes_per_tag`]
    /// attributes and was neutralised (became text, [`Stats::neutralized_tags`]),
    /// but more than [`Limits::max_neutralized_tags`] such tags: the page is
    /// cut before the `<` of the one past that cap.
    Attributes,
    /// The parser reported more than [`Limits::max_parse_errors`] errors.
    Errors,
}

impl CutReason {
    /// A stable name for output (`bytes`, `depth`, `nodes`, `attributes`,
    /// `errors`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bytes => "bytes",
            Self::Depth => "depth",
            Self::Nodes => "nodes",
            Self::Attributes => "attributes",
            Self::Errors => "errors",
        }
    }
}

/// The page was read only in part: why, and where input stopped.
///
/// `at_byte` is an offset into the body. For depth and node cuts it is the
/// end of the chunk in which the cap was passed; the tree is as it was at
/// the cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cut {
    /// The cap.
    pub reason: CutReason,
    /// Bytes of the body that reached the parser.
    pub at_byte: usize,
}

/// Measures of one parse, deterministic for the same input and limits (the
/// tests prove "no blow-up" with these, not with a clock).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    /// Length of the body given.
    pub bytes_total: usize,
    /// Bytes handed to the parser.
    pub bytes_parsed: usize,
    /// Nodes the parser created (including any it made after a cap, in the
    /// rest of that chunk, which are not in the tree).
    pub nodes_created: usize,
    /// Nodes in the document tree (the document node not counted).
    pub nodes_in_tree: usize,
    /// The deepest insertion the sink allowed.
    pub max_depth: usize,
    /// Parse errors html5ever reported (counted, not kept).
    pub parse_errors: usize,
    /// Tags that might have passed [`Limits::max_attributes_per_tag`],
    /// whose `<` was fed to the parser as `&lt;` (they became text).
    pub neutralized_tags: usize,
    /// The most attributes on one element in the tree (never above
    /// [`Limits::max_attributes_per_tag`]).
    pub max_attributes: usize,
}

/// Where a link was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LinkSource {
    /// `<a href>`.
    Anchor,
    /// `<area href>`.
    Area,
    /// `<link href>` (see [`Link::rel`]).
    LinkTag,
    /// `<iframe src>` or `<frame src>`.
    Frame,
    /// `<script src>`.
    Script,
    /// `<meta http-equiv=refresh content="N; url=...">`.
    MetaRefresh,
    /// `<form action>` (the method is in [`Document::forms`]).
    FormAction,
}

impl LinkSource {
    /// A stable name for output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Anchor => "a",
            Self::Area => "area",
            Self::LinkTag => "link",
            Self::Frame => "frame",
            Self::Script => "script",
            Self::MetaRefresh => "meta-refresh",
            Self::FormAction => "form",
        }
    }
}

/// One link to fetch: always `http` or `https`, resolved, without fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// The absolute URL (fragment removed: it is never sent).
    pub url: Url,
    /// The element it came from.
    pub source: LinkSource,
    /// The `rel` tokens of `a`, `area` and `link`, lower case (`nofollow`,
    /// `stylesheet`, `canonical`, ...); empty otherwise.
    pub rel: Vec<String>,
    /// What a person reads as the link (bn-3n26: the crawl frontier matches
    /// its destructive-word list against it): an `<a>`'s text (else its
    /// `title`, else an image's `alt`), an `<area>`'s `alt`; whitespace
    /// collapsed, at most 256 bytes (display); empty for other sources.
    pub text: String,
    /// All of the link's text (its text, `title` and image `alt`) when it is
    /// longer than `text`: what the avoid matcher reads, never cut for
    /// display.
    pub full_text: Option<String>,
    /// Even `full_text` was cut (the matcher's cap, or more nodes than are
    /// read): the link cannot be judged, so it is not followed.
    pub text_cut: bool,
    /// An `aria-labelledby` id of the link names no element: its text cannot
    /// be read in full (`label-unresolved`).
    pub text_unresolved: bool,
    /// The texts (the whole set of label sources, `names.rs`) of the later
    /// links to the same destination, which are not links of their own: the
    /// destination is judged by all of them.
    pub other_texts: Vec<String>,
}

/// A destination refused among the links and forms past a page's caps (a
/// cap limits what is kept, never what is judged): the request it names and
/// the rule that refused it. Only refusals are kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The request's method.
    pub method: crate::crawl::Method,
    /// The address (no fragment); for a `GET` form, the submission's URL.
    pub url: Url,
    /// A `POST` form's urlencoded body.
    pub body: Option<String>,
    /// The rule that refused it (an avoid word, `label-too-long`, ...).
    pub rule: String,
    /// It came from a form, not a link.
    pub form: bool,
}

/// What judges the links and forms a page's caps do not keep
/// ([`extract_judged`]).
pub struct Judge<'a> {
    /// The avoid matcher that judges links.
    pub avoid: &'a crate::crawl::Avoid,
    /// Judges one form (the frontier's rule for a form): its refusals, if
    /// any (the submission, and the action's own address).
    pub form: &'a dyn Fn(&Form) -> Vec<Refusal>,
}

/// The links of a page, in document order, each `(url, source)` once.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Links {
    /// The links.
    pub links: Vec<Link>,
    /// More than [`Limits::max_links`] were found; the rest are not kept,
    /// but each was judged when an avoid matcher was given
    /// ([`extract_judged`]): `refusals` holds the refused ones.
    pub truncated: bool,
    /// Destinations (no fragment) of the links past the cap that the avoid
    /// matcher refused, with the rule: only refusals are kept.
    pub refusals: Vec<Refusal>,
    /// More than [`MAX_LINK_REFUSALS`] distinct destinations were refused
    /// past the cap, so not all are listed: the page's link evidence is
    /// incomplete.
    pub refusals_cut: bool,
    /// URL attributes dropped for their scheme (`javascript:`, `data:`,
    /// `mailto:`, `tel:`, ...).
    pub dropped_scheme: usize,
    /// URL attributes that did not parse or were longer than
    /// [`MAX_URL_BYTES`].
    pub invalid: usize,
    /// What `refusals` holds, for constant-time dedup.
    set: RefusalSet,
}

/// A refusal's identity, for [`RefusalSet`].
type RefusalKey = (crate::crawl::Method, String, Option<String>, String, bool);

/// The one bounded, deduplicating collection of refusals (links and forms
/// both use it): each once, at most [`MAX_LINK_REFUSALS`] kept; one that does
/// not fit sets the caller's `cut`, and after that nothing more is looked at.
/// Constant work per refusal.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct RefusalSet {
    keys: std::collections::HashSet<RefusalKey>,
}

impl RefusalSet {
    /// Adds `refusal` to `list` (once), within the cap, else sets `cut`.
    pub(super) fn add(&mut self, list: &mut Vec<Refusal>, cut: &mut bool, refusal: Refusal) {
        work(1);
        if *cut {
            return;
        }
        let key = (
            refusal.method,
            refusal.url.as_str().to_owned(),
            refusal.body.clone(),
            refusal.rule.clone(),
            refusal.form,
        );
        if self.keys.contains(&key) {
            return;
        }
        if list.len() >= MAX_LINK_REFUSALS {
            *cut = true;
            return;
        }
        self.keys.insert(key);
        list.push(refusal);
    }
}

// Steps of the aggregations that must stay constant per occurrence (the
// repeats of a link's text, the refusals' dedup), counted for tests.
#[cfg(test)]
thread_local! {
    pub(super) static WORK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Counts `n` steps of work (tests only).
#[cfg(test)]
pub(super) fn work(n: usize) {
    WORK.with(|w| w.set(w.get() + n));
}

/// Counts `n` steps of work (tests only).
#[cfg(not(test))]
pub(super) const fn work(_: usize) {}

impl Links {
    /// Keeps a refusal (once per request), within [`MAX_LINK_REFUSALS`];
    /// past it the list is cut.
    pub fn add_refusal(&mut self, refusal: Refusal) {
        self.set
            .add(&mut self.refusals, &mut self.refusals_cut, refusal);
    }
}

/// A form's `method` (WHATWG: an unknown value is `get`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FormMethod {
    /// `get` (the default).
    Get,
    /// `post`.
    Post,
    /// `dialog`: closes a dialog, sends nothing.
    Dialog,
}

/// A form's `enctype` (an unknown value is url-encoded).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Enctype {
    /// `application/x-www-form-urlencoded` (the default).
    UrlEncoded,
    /// `multipart/form-data`.
    Multipart,
    /// `text/plain`.
    TextPlain,
}

/// A form control's type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldKind {
    /// `input type=text`, and every unknown input type.
    Text,
    /// `type=search`.
    Search,
    /// `type=email`.
    Email,
    /// `type=url`.
    Url,
    /// `type=tel`.
    Tel,
    /// `type=password`.
    Password,
    /// `type=number`.
    Number,
    /// `type=range`.
    Range,
    /// `type=date`.
    Date,
    /// `type=time`.
    Time,
    /// `type=datetime-local`.
    DateTimeLocal,
    /// `type=month`.
    Month,
    /// `type=week`.
    Week,
    /// `type=color`.
    Color,
    /// `type=checkbox`.
    Checkbox,
    /// `type=radio`.
    Radio,
    /// `type=file`.
    File,
    /// `type=hidden`.
    Hidden,
    /// `input type=submit` or `<button>` (default type).
    Submit,
    /// `type=image` (submits `name.x` and `name.y`).
    Image,
    /// `type=reset` (input or button): never submitted.
    Reset,
    /// `type=button` (input or button): never submitted.
    Button,
    /// `<select>`.
    Select,
    /// `<textarea>`.
    Textarea,
}

impl FieldKind {
    /// A stable name for output (the HTML type name; `select`, `textarea`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Search => "search",
            Self::Email => "email",
            Self::Url => "url",
            Self::Tel => "tel",
            Self::Password => "password",
            Self::Number => "number",
            Self::Range => "range",
            Self::Date => "date",
            Self::Time => "time",
            Self::DateTimeLocal => "datetime-local",
            Self::Month => "month",
            Self::Week => "week",
            Self::Color => "color",
            Self::Checkbox => "checkbox",
            Self::Radio => "radio",
            Self::File => "file",
            Self::Hidden => "hidden",
            Self::Submit => "submit",
            Self::Image => "image",
            Self::Reset => "reset",
            Self::Button => "button",
            Self::Select => "select",
            Self::Textarea => "textarea",
        }
    }

    /// Whether a value of this kind is a secret for `Debug` (module docs).
    const fn is_secret(self) -> bool {
        matches!(self, Self::Hidden | Self::Password)
    }
}

/// One `<option>` of a `<select>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectOption {
    /// The submitted value: the `value` attribute, else the label.
    pub value: String,
    /// The text, whitespace collapsed (at most [`MAX_TEXT_BYTES`]).
    pub label: String,
    /// Has the `selected` attribute.
    pub selected: bool,
    /// Disabled itself or by its `<optgroup>`.
    pub disabled: bool,
}

/// One form control.
#[derive(Clone, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "plain data: one flag per HTML boolean attribute"
)]
pub struct Field {
    /// Its type.
    pub kind: FieldKind,
    /// The `name` attribute ("" when absent: such a control is not
    /// submitted).
    pub name: String,
    /// The `value` attribute (`on` for a checkbox or radio without one), a
    /// textarea's text, "" for a select (see [`Field::options`]).
    pub value: String,
    /// `type=hidden`: the value is the page's, often a token (module docs).
    pub hidden: bool,
    /// Has `required`.
    pub required: bool,
    /// Has `disabled`, or sits in a disabled `<fieldset>`: not submitted.
    pub disabled: bool,
    /// Has `checked` (checkbox, radio).
    pub checked: bool,
    /// Has `multiple` (select, file, email).
    pub multiple: bool,
    /// The `min` attribute (number, range, dates).
    pub min: Option<String>,
    /// The `max` attribute.
    pub max: Option<String>,
    /// The `maxlength` attribute, when it is a number.
    pub max_length: Option<usize>,
    /// A select's options, in order.
    pub options: Vec<SelectOption>,
    /// The select had more than [`Limits::max_options_per_select`] options.
    pub options_truncated: bool,
    /// For a submit button, an image button or a button: the text the avoid
    /// matcher reads (`names.rs`: aria-label, `aria-labelledby`, labels, its
    /// text, image alts, title, value). Empty for other controls.
    pub label: String,
    /// `label` was cut (a cap): the form cannot be judged.
    pub label_cut: bool,
    /// An `aria-labelledby` id of the control names no element.
    pub label_unresolved: bool,
}

impl fmt::Debug for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Field")
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("value", &Shown::new(&self.value, self.kind.is_secret()))
            .field("hidden", &self.hidden)
            .field("required", &self.required)
            .field("disabled", &self.disabled)
            .field("checked", &self.checked)
            .field("multiple", &self.multiple)
            .field("min", &self.min)
            .field("max", &self.max)
            .field("max_length", &self.max_length)
            .field("options", &self.options)
            .field("options_truncated", &self.options_truncated)
            .field("label", &self.label)
            .field("label_cut", &self.label_cut)
            .field("label_unresolved", &self.label_unresolved)
            .finish()
    }
}

/// A value in `Debug` output: itself, or its length when secret.
struct Shown<'a> {
    value: &'a str,
    secret: bool,
}

impl<'a> Shown<'a> {
    const fn new(value: &'a str, secret: bool) -> Self {
        Self { value, secret }
    }
}

impl fmt::Debug for Shown<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.secret {
            write!(f, "<{} bytes>", self.value.len())
        } else {
            fmt::Debug::fmt(self.value, f)
        }
    }
}

/// One form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    /// Where it submits: `action` resolved against the base URL, or the
    /// document's URL when `action` is absent or empty; `None` when that is
    /// not `http`/`https` (`javascript:`, `mailto:`) or does not parse.
    /// The fragment is removed.
    pub action: Option<Url>,
    /// The method.
    pub method: FormMethod,
    /// The encoding.
    pub enctype: Enctype,
    /// The `id` attribute.
    pub id: Option<String>,
    /// The `name` attribute.
    pub name: Option<String>,
    /// Its controls in document order, owned by form owner rules: a `form=`
    /// attribute, else the parser's form pointer (misnested markup), else
    /// the nearest ancestor form.
    pub fields: Vec<Field>,
    /// More than [`Limits::max_fields_per_form`] controls.
    pub fields_truncated: bool,
}

/// The forms of a page, in document order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Forms {
    /// The forms.
    pub forms: Vec<Form>,
    /// More than [`Limits::max_forms`] forms.
    pub truncated: bool,
    /// The forms past the cap that the judge refused ([`extract_judged`]),
    /// each once, at most [`MAX_LINK_REFUSALS`].
    pub refusals: Vec<Refusal>,
    /// More distinct refusals than [`MAX_LINK_REFUSALS`]: the page's link
    /// evidence is incomplete.
    pub refusals_cut: bool,
}

/// Where a planned value came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValueOrigin {
    /// The page: a hidden field, a `value` attribute, a selected or first
    /// option, a checkbox's value.
    Page,
    /// A typed dummy from [`Form::dummy_plan`].
    Dummy,
}

/// One name and value a submission of the form sends.
#[derive(Clone, PartialEq, Eq)]
pub struct PlannedField {
    /// The control's name (`name.x`/`name.y` for an image button).
    pub name: String,
    /// The value to send.
    pub value: String,
    /// The control's type.
    pub kind: FieldKind,
    /// Where the value came from.
    pub origin: ValueOrigin,
}

impl fmt::Debug for PlannedField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlannedField")
            .field("name", &self.name)
            .field("value", &Shown::new(&self.value, self.kind.is_secret()))
            .field("kind", &self.kind)
            .field("origin", &self.origin)
            .finish()
    }
}

/// One element found by [`Document::select`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selected {
    /// The tag name, lower case.
    pub tag: String,
    /// Its attributes in source order (names lower case).
    pub attrs: Vec<(String, String)>,
    /// Its text (all descendant text), at most [`MAX_TEXT_BYTES`].
    pub text: String,
    /// The text was longer and is cut.
    pub text_truncated: bool,
}

impl Selected {
    /// The value of attribute `name`, if present.
    #[must_use]
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// The result of [`Document::select`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Selection {
    /// Matching elements in document order.
    pub items: Vec<Selected>,
    /// More than [`Limits::max_selected`] matched.
    pub truncated: bool,
}

/// Why [`Document::select`] refused a selector.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SelectError {
    /// Longer than [`MAX_SELECTOR_BYTES`].
    #[error("selector is {len} bytes; at most {max} are accepted")]
    TooLong {
        /// Its length.
        len: usize,
        /// The cap.
        max: usize,
    },
    /// Not a CSS selector the parser accepts.
    #[error("not a valid CSS selector: {0}")]
    Invalid(String),
}

/// Everything [`extract`] reads from a page: plain data, `Send`, for a
/// caller that does not need selectors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extract {
    /// The base URL links were resolved against.
    pub base: Url,
    /// The links.
    pub links: Links,
    /// The forms.
    pub forms: Forms,
    /// Set when the page was read only in part.
    pub cut: Option<Cut>,
    /// Measures of the parse.
    pub stats: Stats,
    /// A `label[for]` or a control's `form` names an id this read does not
    /// hold ([`Document::refs_dangle`]).
    pub refs_dangle: bool,
}

/// A parsed page. Not `Send` (html5ever's strings are not): parse, read and
/// drop it in one synchronous step, never across an `await`. [`extract`]
/// gives the plain-data results.
pub struct Document {
    html: Html,
    url: Url,
    base: Url,
    cut: Option<Cut>,
    stats: Stats,
    owners: HashMap<Handle, Handle>,
    limits: Limits,
    /// Steps spent by [`Document::query`] and the node readers (`query.rs`).
    work: std::cell::Cell<u64>,
    /// The node handles given out (`query.rs`).
    handles: std::cell::RefCell<query::Registry>,
    /// Per element: (actually disabled, has a form owner), computed in one
    /// pass on the first such lookup (`query.rs`).
    control_facts: std::cell::OnceCell<HashMap<Handle, (bool, bool)>>,
    /// The id and label lookups, built once on first use (`names.rs`).
    names: std::cell::OnceCell<names::Names>,
}

impl fmt::Debug for Document {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The tree itself holds page values (tokens): not printed.
        f.debug_struct("Document")
            .field("url", &self.url.as_str())
            .field("base", &self.base.as_str())
            .field("cut", &self.cut)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

/// Parse `body` (decoded, read as UTF-8) fetched from `url` and read its
/// links and forms in one go. Never fails and never panics; see the caps in
/// the module docs.
#[must_use]
pub fn extract(body: &[u8], url: &Url, limits: &Limits) -> Extract {
    extract_judged(body, url, limits, None)
}

/// [`extract`], also judging every link past [`Limits::max_links`] with
/// `avoid` (a cap limits what is kept, never what is judged): the refused
/// ones are in [`Links::refusals`].
#[must_use]
pub fn extract_judged(
    body: &[u8],
    url: &Url,
    limits: &Limits,
    judge: Option<&Judge<'_>>,
) -> Extract {
    let doc = Document::parse(body, url, limits);
    let mut links = doc.links_judged(judge.map(|j| j.avoid));
    let mut forms = doc.forms_judged(judge);
    // One list, one bound: the form refusals join the link refusals.
    for refusal in std::mem::take(&mut forms.refusals) {
        links.add_refusal(refusal);
    }
    links.refusals_cut |= forms.refusals_cut;
    Extract {
        base: doc.base.clone(),
        links,
        forms,
        cut: doc.cut,
        stats: doc.stats,
        refs_dangle: doc.refs_dangle(),
    }
}

/// Bytes of the tail of a body judged at a time ([`judge_tail`]).
pub const TAIL_STEP: usize = 1 << 20;
/// How far each window of [`judge_tail`] reads past its step, so a tag or a
/// label that begins in one window is whole in it.
pub const TAIL_OVERLAP: usize = 256 << 10;

/// What [`judge_tail`] found.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tail {
    /// The links and forms of the tail that were refused.
    pub refusals: Vec<Refusal>,
    /// The list was cut, or a window was cut by a parser cap: the tail's
    /// link evidence is incomplete.
    pub cut: bool,
}

/// Where the tail of a body begins.
///
/// At `head_len`, the bytes the parser was given, or, when a cap of its own
/// (depth, nodes, parse errors, attributes) stopped it earlier, a chunk
/// before the point it stopped at (the chunk it froze in is built into the
/// tree only up to the cap). [`judge_tail`] proves the start is sound.
#[must_use]
pub fn tail_start(extract: &Extract, head_len: usize) -> usize {
    extract.cut.map_or(head_len, |c| {
        c.at_byte.saturating_sub(CHUNK_BYTES).min(head_len)
    })
}

/// Judges the links and forms of a body's tail, the part past the parsed
/// bytes `body[..cap]`, where `cap` is [`tail_start`].
///
/// A cap limits what is kept, never what is judged: the tail goes through
/// overlapping windows, each parsed alone with nothing kept but refusals. A
/// window is parsed from a fresh tokenizer, so the chain is sound only if
/// every window starts where the true tokenization was in the Data state
/// (between tokens, outside any comment, raw text, tag or foreign content),
/// by induction:
///
/// - The head is read from the document start, which is such a place, by
///   [`tail_scan::unsettled_at_end`]. If it ends anywhere but the Data state
///   with nothing open, the page is incomplete (`cut`) and nothing is
///   judged; else `cap` is a Data-state start and the first window starts
///   there.
/// - Each window is read by the same tokenizer from its own start, a proved
///   place, and its successor starts at the first place at or after the
///   step that [`tail_scan::next_edge`] proves in the Data state (a plain
///   text byte before it was emitted as text, outside raw text and foreign
///   content). A window with no such place (a long comment, script or tag
///   covers it) is incomplete: no further start can be vouched for.
///
/// An element that began before the next start and is open at the end of its
/// window was read only in part, so that is incomplete too. `base` is the
/// page's resolved base. An id or label that a window does not hold is
/// unresolved there, which refuses (a fail-closed cost on huge pages).
#[must_use]
pub fn judge_tail(body: &[u8], cap: usize, base: &Url, limits: &Limits, judge: &Judge<'_>) -> Tail {
    let cap = cap.min(body.len());
    let bytes = &body[cap..];
    if bytes.is_empty() {
        return Tail::default();
    }
    if tail_scan::unsettled_at_end(&body[..cap]) {
        return Tail {
            refusals: Vec::new(),
            cut: true,
        };
    }
    let window_limits = Limits {
        max_links: 0,
        max_forms: 0,
        ..*limits
    };
    let mut out = Links::default();
    let mut cut = false;
    let mut at = 0;
    loop {
        let end = (at + TAIL_STEP + TAIL_OVERLAP).min(bytes.len());
        let window = &bytes[at..end];
        let doc = Document::parse(window, base, &window_limits);
        // A label whose control, or a control whose form, lies in another
        // window (or in the head) was read without it: unproven.
        cut |= doc.cut.is_some() || doc.refs_dangle() || doc.has_base_element();
        let mut links = doc.links_judged(Some(judge.avoid));
        let forms = doc.forms_judged(Some(judge));
        cut |= links.refusals_cut || forms.refusals_cut;
        for refusal in std::mem::take(&mut links.refusals)
            .into_iter()
            .chain(forms.refusals)
        {
            out.add_refusal(refusal);
        }
        if end == bytes.len() {
            break;
        }
        let Some(edge) = tail_scan::next_edge(window, TAIL_STEP) else {
            cut = true;
            break;
        };
        // An element that starts before the next window does and is still
        // open at the end of this one was read only in part: a bound is
        // never a pass.
        cut |= edge.open;
        at += edge.next;
    }
    Tail {
        refusals: out.refusals,
        cut: cut || out.refusals_cut,
    }
}

/// One run of invalid bytes that became a U+FFFD in the parsed text.
#[derive(Clone, Copy)]
struct Replaced {
    /// Where the U+FFFD starts in the text.
    text_start: usize,
    /// How many input bytes it stands for.
    input_len: usize,
}

/// The U+FFFD of lossy decoding, in UTF-8 bytes.
const REPLACEMENT_LEN: usize = 3;

/// `input` read as UTF-8 with each run of invalid bytes replaced by one
/// U+FFFD (as `String::from_utf8_lossy` does), with where each replacement
/// is, so an offset in the text maps back to the input exactly.
fn decode(input: &[u8]) -> (String, Vec<Replaced>) {
    let mut text = String::with_capacity(input.len());
    let mut replaced = Vec::new();
    for chunk in input.utf8_chunks() {
        text.push_str(chunk.valid());
        let invalid = chunk.invalid();
        if !invalid.is_empty() {
            replaced.push(Replaced {
                text_start: text.len(),
                input_len: invalid.len(),
            });
            text.push('\u{FFFD}');
        }
    }
    (text, replaced)
}

/// The input offset of text offset `pos`: exact on a character boundary,
/// the start of the run for a position inside a U+FFFD, never later.
fn input_offset(replaced: &[Replaced], pos: usize) -> usize {
    let done = replaced.partition_point(|r| r.text_start + REPLACEMENT_LEN <= pos);
    let ahead: usize = replaced[..done].iter().map(|r| r.input_len).sum();
    if let Some(r) = replaced.get(done)
        && r.text_start < pos
    {
        // Inside a replacement: the start of the bytes it stands for.
        return r.text_start + ahead - REPLACEMENT_LEN * done;
    }
    pos + ahead - REPLACEMENT_LEN * done
}

/// The offset in the original bytes of text offset `pos`, through the two
/// rewrites before parsing: invalid bytes (`replaced`) and each `<` turned
/// into `&lt;` (`neutralize`, offsets in the bytes), exact or earlier.
fn original_offset(replaced: &[Replaced], neutralize: &[usize], pos: usize, len: usize) -> usize {
    let at = input_offset(replaced, pos).min(len);
    let before = neutralize
        .iter()
        .enumerate()
        .take_while(|&(k, &n)| n + 3 * k < at)
        .count();
    at.saturating_sub(3 * before)
}

impl Document {
    /// Parse `body` (decoded, read as UTF-8 with invalid bytes replaced),
    /// fetched from `url`, within `limits`. Never fails and never panics: a
    /// cap cuts the page and [`Document::cut`] says so.
    #[must_use]
    pub fn parse(body: &[u8], url: &Url, limits: &Limits) -> Self {
        let max_bytes = limits.max_bytes.min(HARD_MAX_BYTES);
        let mut cut = None;
        let mut bytes = body;
        if bytes.len() > max_bytes {
            bytes = &bytes[..max_bytes];
            cut = Some(Cut {
                reason: CutReason::Bytes,
                at_byte: max_bytes,
            });
        }
        let found = scan::scan(
            bytes,
            limits.max_attributes_per_tag,
            limits.max_neutralized_tags,
        );
        if let Some(at) = found.cut {
            bytes = &bytes[..at];
            cut = Some(Cut {
                reason: CutReason::Attributes,
                at_byte: at,
            });
        }
        // Each possible attribute bomb's `<` goes in as `&lt;` (scan.rs).
        let rewritten;
        let input = if found.neutralize.is_empty() {
            bytes
        } else {
            rewritten = scan::neutralized(bytes, &found.neutralize);
            &rewritten[..]
        };
        // A cut in the middle of a UTF-8 sequence becomes one U+FFFD.
        let (text, replaced) = decode(input);

        let shared = Rc::new(Shared::default());
        let sink = CappedSink::new(Rc::clone(&shared), limits);
        let opts = ParseOpts {
            tree_builder: TreeBuilderOpts {
                // `<noscript>` as markup: the crawler wants its fallbacks.
                scripting_enabled: false,
                ..TreeBuilderOpts::default()
            },
            ..ParseOpts::default()
        };
        let mut parser = parse_document(sink, opts);
        let mut pos = 0;
        while pos < text.len() {
            let end = text.floor_char_boundary(pos.saturating_add(CHUNK_BYTES));
            // A chunk is far longer than one character, so `end > pos`.
            let end = if end > pos { end } else { text.len() };
            parser.process(StrTendril::from_slice(&text[pos..end]));
            pos = end;
            if shared.frozen.get().is_some() {
                break;
            }
        }
        let html = parser.finish();

        // Offsets are in the text: longer where invalid UTF-8 became U+FFFD
        // and three bytes longer per `&lt;` before them, so map back exactly
        // (or to an earlier byte, never a later one) and clamp to the body.
        let mut parsed = bytes.len();
        if let Some(reason) = shared.frozen.get() {
            parsed =
                original_offset(&replaced, &found.neutralize, pos, input.len()).min(bytes.len());
            // The cap that stopped input first is the one reported.
            if cut.is_none_or(|c| parsed < c.at_byte) {
                cut = Some(Cut {
                    reason,
                    at_byte: parsed,
                });
            }
        }
        let mut nodes_in_tree = 0_usize;
        let mut max_attributes = 0;
        for node in html.tree.root().descendants().skip(1) {
            nodes_in_tree += 1;
            if let Node::Element(e) = node.value() {
                max_attributes = max_attributes.max(e.attrs().count());
            }
        }
        let stats = Stats {
            bytes_total: body.len(),
            bytes_parsed: parsed,
            nodes_created: shared.created.get(),
            nodes_in_tree,
            max_depth: shared.max_depth.get(),
            parse_errors: shared.errors.get(),
            neutralized_tags: found.neutralize.len(),
            max_attributes,
        };
        let base = links::base_url(&html, url);
        let owners = shared.form_owner.take();
        Self {
            html,
            url: url.clone(),
            base,
            cut,
            stats,
            owners,
            limits: *limits,
            work: std::cell::Cell::new(0),
            handles: std::cell::RefCell::default(),
            control_facts: std::cell::OnceCell::new(),
            names: std::cell::OnceCell::new(),
        }
    }

    /// The parsed tree, for a crate-internal reader that walks it itself
    /// (`crawl::shell`, bn-3572). Not public: no scraper type leaves core.
    pub(crate) const fn tree(&self) -> &Html {
        &self.html
    }

    /// The URL the page was fetched from.
    #[must_use]
    pub const fn url(&self) -> &Url {
        &self.url
    }

    /// The base URL: the first `<base href>` resolved against
    /// [`Document::url`], or that URL when there is none (or it is not a
    /// URL, or is `data:` or `javascript:`).
    #[must_use]
    pub const fn base_url(&self) -> &Url {
        &self.base
    }

    /// Set when the page was read only in part.
    #[must_use]
    pub const fn cut(&self) -> Option<Cut> {
        self.cut
    }

    /// Measures of the parse.
    #[must_use]
    pub const fn stats(&self) -> Stats {
        self.stats
    }

    /// The links to fetch, in document order (module docs).
    #[must_use]
    pub fn links(&self) -> Links {
        self.links_judged(None)
    }

    /// [`Document::links`], judging the links past the cap with `avoid`.
    #[must_use]
    pub fn links_judged(&self, avoid: Option<&crate::crawl::Avoid>) -> Links {
        links::links(
            &self.html,
            &self.base,
            &self.limits,
            self.names.get_or_init(|| names::Names::new(&self.html)),
            avoid,
        )
    }

    /// Whether the document holds a `<base>` element.
    ///
    /// A tail window of a page read in parts resolves against the one base of
    /// the whole document, never one it finds itself; a window with a `base`
    /// in it is unproven (it could be the first, or a later one that the
    /// document ignores).
    #[must_use]
    pub fn has_base_element(&self) -> bool {
        self.html
            .tree
            .root()
            .descendants()
            .filter_map(scraper::ElementRef::wrap)
            .any(|e| e.value().name() == "base")
    }

    /// Whether a `label[for]` or a control's `form` names an id this document
    /// does not hold. In one window of a page read in parts, that is a label
    /// or an owner whose other end the window never saw: the names read of
    /// the controls and forms in it are not complete.
    #[must_use]
    pub fn refs_dangle(&self) -> bool {
        self.names
            .get_or_init(|| names::Names::new(&self.html))
            .dangling(&self.html)
    }

    /// The forms, in document order, with their fields.
    #[must_use]
    pub fn forms(&self) -> Forms {
        self.forms_judged(None)
    }

    /// [`Document::forms`], judging the forms past the cap with `judge`.
    #[must_use]
    pub fn forms_judged(&self, judge: Option<&Judge<'_>>) -> Forms {
        forms::forms(
            &self.html,
            &self.url,
            &self.base,
            &self.owners,
            &self.limits,
            self.names.get_or_init(|| names::Names::new(&self.html)),
            judge,
        )
    }

    /// The `value` of every `<input>` named exactly `name` (any type), in
    /// document order: the `input[name=x]` lookup of correlation and CSRF
    /// discovery, without a selector. At most [`Limits::max_selected`].
    #[must_use]
    pub fn field_values(&self, name: &str) -> Vec<String> {
        self.html
            .tree
            .root()
            .descendants()
            .filter_map(|node| match node.value() {
                Node::Element(e) if e.name() == "input" && e.attr("name") == Some(name) => {
                    Some(e.attr("value").unwrap_or_default().to_owned())
                }
                _ => None,
            })
            .take(self.limits.max_selected)
            .collect()
    }

    /// The elements matching a CSS selector (`input[name=csrf]`,
    /// `meta[name=csrf-token]`), in document order, as plain data.
    ///
    /// # Errors
    ///
    /// [`SelectError::TooLong`] past [`MAX_SELECTOR_BYTES`];
    /// [`SelectError::Invalid`] when the selector does not parse.
    pub fn select(&self, css: &str) -> Result<Selection, SelectError> {
        if css.len() > MAX_SELECTOR_BYTES {
            return Err(SelectError::TooLong {
                len: css.len(),
                max: MAX_SELECTOR_BYTES,
            });
        }
        let selector = Selector::parse(css).map_err(|e| SelectError::Invalid(e.to_string()))?;
        let mut selection = Selection::default();
        // From the document's top-level elements (never `root_element`,
        // which panics on an empty tree), so detached nodes are not seen.
        let tops = self
            .html
            .tree
            .root()
            .children()
            .filter_map(ElementRef::wrap);
        for top in tops {
            for element in top.select(&selector) {
                if selection.items.len() == self.limits.max_selected {
                    selection.truncated = true;
                    return Ok(selection);
                }
                let (text, text_truncated) = forms::text_of(element, MAX_TEXT_BYTES);
                selection.items.push(Selected {
                    tag: element.value().name().to_owned(),
                    attrs: element
                        .value()
                        .attrs()
                        .map(|(n, v)| (n.to_owned(), v.to_owned()))
                        .collect(),
                    text,
                    text_truncated,
                });
            }
        }
        Ok(selection)
    }
}

impl Form {
    /// The typed dummy-value plan: the names and values a submission sends
    /// (plan 9.1), in field order. Disabled and unnamed controls, files,
    /// reset and plain buttons send nothing. A page value is kept (hidden
    /// fields, `value` attributes, a selected option); otherwise each type
    /// gets a dummy that its validation accepts: `teapot@example.com` for
    /// email, `min` or 1 for number, `2024-01-01` for date, the first
    /// enabled option for select, every checkbox checked, the checked (or
    /// first) radio of each group, `teapot` for text and textarea, cut to
    /// `maxlength`. The first submit button is included when named.
    #[must_use]
    pub fn dummy_plan(&self) -> Vec<PlannedField> {
        forms::dummy_plan(&self.fields)
    }

    /// The URL a `GET` submission of `plan` requests: the action with its
    /// query replaced by the url-encoded plan (WHATWG "mutate action
    /// URL"). `None` for another method or an action that is not a link.
    #[must_use]
    pub fn get_url(&self, plan: &[PlannedField]) -> Option<Url> {
        if self.method != FormMethod::Get {
            return None;
        }
        let mut url = self.action.clone()?;
        url.set_query(Some(&urlencode(plan)));
        Some(url)
    }
}

/// `application/x-www-form-urlencoded` of a plan: the query of a `GET`
/// form, the body of a url-encoded `POST`.
#[must_use]
pub fn urlencode(plan: &[PlannedField]) -> String {
    let mut out = url::form_urlencoded::Serializer::new(String::new());
    for field in plan {
        out.append_pair(&field.name, &field.value);
    }
    out.finish()
}
