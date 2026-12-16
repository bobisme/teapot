//! Correlation: explain later values from earlier responses (plan 9.8, 12).
//!
//! [`correlate`] reads an ordered recording ([`Exchange`]s: a request and
//! its response, bodies already content-decoded) and says, for each value a
//! later request sends that an earlier response handed out, how a macro
//! reproduces it: an extract rule on the earlier step ([`Extract`]) and a
//! substitution on the later one ([`Sub`]). A value it cannot explain is
//! listed in [`Correlation::unexplained`] with its step and location, which
//! is what `macros check` reports (bn-211n) and what `macros record` and
//! `sessions capture` store as a session secret when it is a credential
//! (bn-1752, bn-17hn). Pure: no I/O, no clock, the same input gives the same
//! output in the same order. Fuzz target: `fuzz/fuzz_targets/correlate.rs`.
//!
//! # Using the result
//!
//! [`Correlation::steps`] has one [`StepRules`] per exchange considered, in
//! order: append its `extract` to that step's `[[steps.extract]]` and its
//! `substitute` to its `[[steps.substitute]]`. Every rule was checked
//! against the response it came from (it reads exactly the value) and
//! passes [`crate::macros::Macro::validate`] for its kind; every variable is
//! defined by an earlier step than the one that uses it. Variable names
//! come from the source (`csrf_token`, `sid`, `X-CSRF-Token`; a second rule
//! with the same name gets `_2`, `_3`). [`Correlation::explained`] links each
//! explained value to its rule and substitution, for printing.
//!
//! **Cookies.** A request cookie explained by an earlier `Set-Cookie` of the
//! same name is reported like any other value (a `set_cookie` rule and a
//! `cookie:<name>` substitution), with [`Explained::cookie_jar`] set: a
//! session's cookie jar reproduces it by itself. A caller that records with
//! a session drops that rule and substitution (and writes the `Cookie`
//! header as `{{session.cookie.<name>}}`, or leaves it out); a caller with
//! no session keeps them. Nothing else in the result depends on that
//! choice: a rule is used by its own substitutions only.
//!
//! **Credentials.** A value nothing explains is never turned into a rule.
//! A credential typed by the user (a login form's password) or a token that
//! appeared in no response is in [`Correlation::unexplained`] with its
//! location; [`Unexplained::credential_name`] says its name looks like a
//! credential's, and such a value is listed even when it is too short to
//! explain. The caller's own sensitive-name rules decide what becomes a
//! secret; the value is a [`Secret`] behind [`Unexplained::value`], so the
//! one place that stores it writes `expose_secret()`. No `Debug` in this
//! module, and no [`Unexplained::preview`], prints any byte of a value:
//! only locations, names and lengths.
//!
//! # Which values
//!
//! The candidates of a request are its parameters as `core::shape` lists
//! them ([`crate::shape::params`]: templated path segments, query, form,
//! JSON leaves, multipart fields, cookies, and the credential and token
//! headers of [`crate::shape::INTERESTING_HEADERS`]), decoded, so a value
//! sent url-encoded is compared in its decoded form; then every other
//! request header but the standard ones that never carry a server's value
//! ([`headers`]: `X-Checkout-Token`, `X-Foo`), read by correlation alone so
//! the parameter inventory and the shape keys stay as they are. Such a
//! header is reported unexplained only when some earlier response held its
//! value (a constant header no response issued is the client's, whatever
//! its name). In a header of the form
//! `<scheme> <token>` (`Authorization: Bearer ...`) the token is the value
//! and the scheme stays literal in the substitution. A value is explained
//! only when it cannot match by coincidence ([`value`]):
//!
//! | Tier | A value in it | Explained by |
//! |---|---|---|
//! | weak | shorter than 8 bytes; a byte that is not printable ASCII; a date or ISO timestamp; fewer than 5 distinct bytes; letters (and punctuation) only; mixed with fewer than 3 digits or 2 letters; all digits and shorter than 10 | nothing, ever |
//! | structured | 8 or more bytes, at least 3 digits and 2 letters (`csrf-0001`, `sess-0001`), or 10 or more digits | a whole structured value equal to it: a `Set-Cookie`, a header, a JSON leaf, an `<input>` or `<meta>` value |
//! | text | 12 or more bytes and 8 or more distinct bytes, and a UUID, 16 or more hex digits with a digit and a letter, 16 or more digits, or a base64 or base64url token with upper case, lower case and digits that switches between letters and digits 3 or more times | also an occurrence in free text (inline script), by a regex |
//!
//! Never explained (the negative fixtures): `1`, `true`, `false`, `null`,
//! `en`, `en-US`, `12345`, `123456789`, `2024-01-01`,
//! `2024-01-01T10:00:00Z`, `password`, `checkout`, `application/json`,
//! `XMLHttpRequest`, `price_asc`, `aaaa1111`, `192.168.1.10`, `HTTP/1.1`,
//! `windows10`, `en_US.UTF-8`, `hello world 2024`.
//!
//! A value is explained only when it is the server's: some response before
//! the first request that sends it holds it. A value the client sent first
//! (a typed name echoed back on the next page) is never explained by its
//! echo. An unexplained value is reported once in
//! [`Correlation::unexplained`], at the first request that sends it. Each
//! later request that sends a value that is not the server's (a weak value,
//! or one no response held before its first request) is listed in
//! [`Correlation::resent`], with the same fields (bn-373o): a caller that
//! writes only some of the steps (`sessions capture`) judges every step it
//! writes, not only the one that sent the value first. A caller that
//! writes every step can read `unexplained` alone.
//!
//! # Which rule
//!
//! For each occurrence the latest earlier response that holds the value in
//! a structured place is used ("the most recent earlier response first");
//! only when no response does, the latest one where it is in free text
//! (inline script, a JSON-in-HTML blob) is read by a regex. Within one
//! response, the source whose name matches the parameter's best wins: the
//! same name (ASCII case aside), then the same when compared lower case with
//! letters and digits only (`csrf_token` and `csrf-token`), then one ending
//! with the other (`x-csrf-token` and `csrf_token`). Then the kind, most
//! stable first: `Set-Cookie` by name, a header by name, a JSON leaf by
//! pointer, a `<meta>` by `meta[name="..."]`, an `<input>` by
//! `input[name="..."]` (never by position), then a regex. Other sources that
//! also held the value are in [`Explained::alternatives`].
//!
//! So a login form's `csrf_token` field is read from the hidden field of the
//! page before it (`input[name="csrf_token"]`, the same name). A request's
//! `X-CSRF-Token` header, where the page carries the same token in `<meta
//! name="csrf-token">`, a hidden field and an `X-CSRF-Token` response
//! header, is read from the response header: it does not depend on the
//! page's markup (a template change or a JSON response keeps it working) and
//! its name is the request header's own; the meta tag is the alternative.
//! Without the response header the meta tag is used: one per page, meant
//! for scripts that set the header, where a page can hold many forms.
//!
//! A regex is built from the escaped literal text just before the value (4
//! to 32 bytes, on the same line) and a character class made from the
//! value's own characters (`[A-Za-z0-9\x{2d}]+`), with the escaped text just
//! after it when the class alone would run past the value. It is kept only
//! when its first match in that response is exactly the value.
//!
//! Not explained, and reported as such ([`Why`]): a value that is in an
//! earlier response only url-encoded, base64-encoded or JSON-escaped
//! ([`Why::Encoded`]: no extract kind decodes, so it needs a `compute`
//! step); a value inside a header such as `Location` or in text too weak
//! for a regex ([`Why::NoRule`]); a value in a multipart field, a cookie,
//! header or JSON key sent more than once in one request, or a name no
//! substitution can write ([`Why::NoSubstitution`]); and anything past a bound
//! ([`Why::Limit`]).
//!
//! # Algorithm
//!
//! Near-linear in the bytes read: no step compares every value with every
//! response.
//!
//! 1. For each request, its parameters ([`crate::shape::params`], then
//!    [`headers::params`]); those in
//!    the structured or text tier (or named like a credential) are the
//!    candidates, at most [`MAX_CANDIDATES_PER_REQUEST`]. Distinct values
//!    are interned in a hash map.
//! 2. Each candidate's value, and its url-encoded, base64 and JSON-escaped
//!    forms, are put in a many-pattern index keyed by their first 8 bytes
//!    (`search.rs`).
//! 3. One pass over each response that some later request could use: its
//!    `Set-Cookie`s, headers, JSON leaves (when it is JSON) and `<input>`
//!    and `<meta>` values (when it is HTML, through `core::html`) are each
//!    looked up in the map (one hash lookup per value), and its body text
//!    and header values are walked once by the pattern index. Each match is
//!    checked there, while the response is parsed, by reading it back with
//!    the rule it would become.
//! 4. For each request occurrence, in order, the best checked source of an
//!    earlier step is chosen (above) and its rule and substitution written.
//!
//! # Bounds
//!
//! | Bound | Value |
//! |---|---|
//! | exchanges considered (more are ignored and counted) | [`MAX_EXCHANGES`] (256) |
//! | candidate occurrences per request | [`MAX_CANDIDATES_PER_REQUEST`] (64) |
//! | header fields of a request read by [`headers`] | [`headers::MAX_REQUEST_HEADERS`] (256); a name longer than [`crate::shape::MAX_NAME`] (256) is skipped |
//! | bytes of a candidate value | [`crate::shape::MAX_VALUE`] (1 KiB; a longer [`headers`] value is skipped, not cut) |
//! | bytes of a response body searched and parsed | [`MAX_BODY`] (1 MiB) |
//! | body bytes searched in all | [`MAX_SEARCHED_BYTES`] (256 MiB) |
//! | body bytes parsed as JSON or HTML in all | [`MAX_PARSED_BYTES`] (64 MiB) |
//! | pattern comparisons in all | [`MAX_COMPARISONS`] (16 Mi) |
//! | `Set-Cookie`s, headers, JSON leaves read per response | [`MAX_SET_COOKIES`] (64), [`MAX_HEADERS`] (256), [`MAX_JSON_LEAVES`] (8,192) at depth up to [`MAX_JSON_DEPTH`] (32) |
//! | `<input>` and `<meta>` read per response | `core::html`'s `max_selected` (1,000) each |
//! | checked sources kept per value and response; in all | [`MAX_SOURCES_PER_STEP`] (4); [`MAX_SOURCES`] (65,536) |
//! | regex rules built in all | [`MAX_REGEX_RULES`] (64) |
//! | CSS selector rules checked against their page in all | [`MAX_CSS_CHECKS`] (256) |
//! | extract rules and substitutions per step | the model's `MAX_EXTRACTS` (32) and `MAX_SUBSTITUTES` (64) |
//!
//! A bound that cuts work sets [`Stats::limited`]; the result is still
//! correct for what was read (a value not reached is unexplained, never
//! wrongly explained). [`Stats`] counts the work done, which is how the
//! tests prove the search near-linear (no wall clock).
//!
//! Owner: bn-2wyh (M4, notes/m4-layout.md).

mod extract;
mod gather;
pub mod headers;
mod resolve;
mod search;
#[cfg(test)]
mod tests;
pub mod value;

use std::fmt;

use crate::flow::{Destination, Headers, Request, Response};
use crate::macros::{Extract, ExtractFrom, Sub};
use crate::session::Secret;
use crate::shape::{Input, Location};

pub use extract::{
    EXACT_ARRAY, EXACT_BOOL, EXACT_NUMBER, EXACT_OBJECT, EXACT_STRING, EXACT_TEXT,
    EXTRACT_MAX_BODY, Exact,
};

/// Most exchanges considered; later ones are ignored.
pub const MAX_EXCHANGES: usize = 256;
/// Most candidate occurrences taken from one request.
pub const MAX_CANDIDATES_PER_REQUEST: usize = 64;
/// Most bytes of one response body searched and parsed.
pub const MAX_BODY: usize = 1024 * 1024;
/// Most body bytes searched in one correlation.
pub const MAX_SEARCHED_BYTES: u64 = 256 * 1024 * 1024;
/// Most body bytes parsed as JSON or HTML in one correlation.
pub const MAX_PARSED_BYTES: u64 = 64 * 1024 * 1024;
/// Most pattern comparisons in one correlation.
pub const MAX_COMPARISONS: u64 = 16 * 1024 * 1024;
/// Most `Set-Cookie` fields read per response.
pub const MAX_SET_COOKIES: usize = 64;
/// Most headers read per response.
pub const MAX_HEADERS: usize = 256;
/// Most JSON leaves read per response.
pub const MAX_JSON_LEAVES: usize = 8192;
/// Deepest JSON nesting followed.
pub const MAX_JSON_DEPTH: usize = 32;
/// Most checked sources kept for one value in one response.
pub const MAX_SOURCES_PER_STEP: usize = 4;
/// Most checked sources kept in one correlation.
pub const MAX_SOURCES: usize = 65_536;
/// Most regex rules built in one correlation.
pub const MAX_REGEX_RULES: usize = 64;
/// Most CSS selector rules checked against their page in one correlation
/// (each check runs the selector over the page).
pub const MAX_CSS_CHECKS: usize = 256;
/// Most alternatives listed per explained value.
pub const MAX_ALTERNATIVES: usize = 4;

/// One request and its response, as recorded. Bodies are content-decoded
/// by the caller.
#[derive(Clone, Copy)]
pub struct Exchange<'a> {
    /// The request (method, target, headers, decoded body).
    pub request: Input<'a>,
    /// The response, if one was received.
    pub response: Option<Reply<'a>>,
}

/// A response as correlation reads it.
#[derive(Clone, Copy)]
pub struct Reply<'a> {
    /// The headers.
    pub headers: &'a Headers,
    /// The body, content-decoded.
    pub body: &'a [u8],
}

impl<'a> Exchange<'a> {
    /// A captured flow: its destination, request and decoded request body,
    /// and its response with the decoded response body. `None` when the
    /// request line did not parse.
    #[must_use]
    pub fn from_flow(
        destination: &'a Destination,
        request: &'a Request,
        request_body: &'a [u8],
        response: Option<(&'a Response, &'a [u8])>,
    ) -> Option<Self> {
        Some(Self {
            request: Input::from_request(destination, request, request_body)?,
            response: response.map(|(r, body)| Reply {
                headers: &r.headers,
                body,
            }),
        })
    }
}

impl fmt::Debug for Exchange<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Exchange")
            .field("path_len", &self.request.path.len())
            .field("body_len", &self.request.body.len())
            .field("response_body_len", &self.response.map(|r| r.body.len()))
            .finish_non_exhaustive()
    }
}

/// What correlation found.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Correlation {
    /// One entry per exchange considered, in order: the rules to add to
    /// that step.
    pub steps: Vec<StepRules>,
    /// Each explained value, in request order.
    pub explained: Vec<Explained>,
    /// Each value that could not be explained, in request order, at the
    /// first request that sends it.
    pub unexplained: Vec<Unexplained>,
    /// Each later send of a value that is not the server's, in request
    /// order (module doc, bn-373o): the first send is in `unexplained`
    /// (unless it is a header only correlation reads that no response
    /// held).
    pub resent: Vec<Unexplained>,
    /// The work done.
    pub stats: Stats,
}

/// The rules correlation adds to one step.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct StepRules {
    /// Read from this step's response.
    pub extract: Vec<Extract>,
    /// Put into this step's request.
    pub substitute: Vec<Sub>,
}

/// A value of a later request and the earlier response that explains it.
#[derive(Clone, PartialEq, Eq)]
pub struct Explained {
    /// The request's step (0-based index into the exchanges).
    pub step: usize,
    /// Where the value is in that request.
    pub location: Location,
    /// The parameter's name as `core::shape` gives it (a header read by
    /// [`headers`] alone: its lower-case name, at `location` `header`).
    pub name: String,
    /// Which occurrence of that location and name.
    pub occurrence: usize,
    /// Bytes in the value.
    pub len: usize,
    /// The value, private: read through [`Explained::value`] (bn-36pg: `macros
    /// check` looks for it written literally in the file).
    value: Secret,
    /// The step whose response it is read from (before `step`).
    pub source_step: usize,
    /// What the rule reads.
    pub from: ExtractFrom,
    /// Index of the rule in `steps[source_step].extract`.
    pub rule: usize,
    /// Index of the substitution in `steps[step].substitute`.
    pub substitute: usize,
    /// The variable.
    pub variable: String,
    /// A request cookie set by an earlier `Set-Cookie` of the same name: a
    /// session's cookie jar reproduces it (module doc, "Cookies").
    pub cookie_jar: bool,
    /// Other places that also held the value, latest first.
    pub alternatives: Vec<Alternative>,
}

/// Another source of an explained value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Alternative {
    /// The step whose response held it.
    pub step: usize,
    /// What a rule would read there.
    pub from: ExtractFrom,
}

impl Explained {
    /// The value, as a [`Secret`]: an explained value may be a credential,
    /// so a caller that compares it writes `expose_secret()` at that one
    /// place and prints nothing of it.
    #[must_use]
    pub const fn value(&self) -> &Secret {
        &self.value
    }
}

/// A value of a request that no earlier response explains.
#[derive(Clone, PartialEq, Eq)]
pub struct Unexplained {
    /// The request's step (0-based).
    pub step: usize,
    /// Where the value is.
    pub location: Location,
    /// The parameter's name.
    pub name: String,
    /// Which occurrence of that location and name.
    pub occurrence: usize,
    /// The value (the token alone for `<scheme> <token>` headers), private:
    /// read through [`Unexplained::value`].
    value: Secret,
    /// The name looks like a credential's (`password`, `token`, `session`,
    /// `Authorization`, ...).
    pub credential_name: bool,
    /// Why.
    pub why: Why,
}

impl Unexplained {
    /// The value, as a [`Secret`]: an unexplained value may be a
    /// credential, so a caller writes `expose_secret()` at the one place it
    /// stores it as a session secret.
    #[must_use]
    pub const fn value(&self) -> &Secret {
        &self.value
    }

    /// Bytes in the value.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.value.len()
    }

    /// The value is empty (never, for a reported value).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.value.is_empty()
    }

    /// What `macros check` may print for the value: its size only
    /// (`<24 bytes>`), never any byte of it. The value is identified by
    /// step, location, name and occurrence.
    #[must_use]
    pub fn preview(&self) -> String {
        format!("<{} bytes>", self.value.len())
    }
}

/// Why a value is unexplained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Why {
    /// No earlier response holds it (a value made by client-side script, a
    /// value the user typed, a credential).
    NotFound,
    /// An earlier response holds it only encoded; no extract kind decodes,
    /// so it needs a `compute` step.
    Encoded {
        /// The latest such step.
        step: usize,
        /// How it was encoded there.
        encoding: Encoding,
    },
    /// An earlier response holds it, but in a place no rule reads exactly
    /// (inside a `Location` or other header, or in text too weak for a
    /// regex).
    NoRule {
        /// The latest such step.
        step: usize,
    },
    /// Explained, but the request location cannot be substituted (a
    /// multipart field, a repeated cookie, header or JSON key, a name the
    /// edit language refuses, a path segment written encoded).
    NoSubstitution,
    /// A bound of this module or of the macro model was reached.
    Limit,
}

/// How an encoded value was written in a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// Percent-encoded.
    UrlEncoded,
    /// Standard base64.
    Base64,
    /// Escaped as in a JSON string.
    JsonEscaped,
}

/// The work one correlation did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    /// Exchanges considered.
    pub exchanges: usize,
    /// Exchanges ignored past [`MAX_EXCHANGES`].
    pub ignored: usize,
    /// Distinct candidate values.
    pub candidates: usize,
    /// Candidate occurrences in requests.
    pub occurrences: usize,
    /// Responses read.
    pub responses_read: usize,
    /// Structured values looked up (cookies, headers, leaves, fields).
    pub lookups: u64,
    /// Patterns in the index.
    pub patterns: usize,
    /// Body and header bytes walked by the pattern index.
    pub searched_bytes: u64,
    /// Pattern comparisons made.
    pub comparisons: u64,
    /// Body bytes parsed as JSON or HTML.
    pub parsed_bytes: u64,
    /// Regex rules built.
    pub regex_rules: usize,
    /// A bound cut the work.
    pub limited: bool,
}

impl fmt::Debug for Correlation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Correlation")
            .field("steps", &self.steps)
            .field("explained", &self.explained)
            .field("unexplained", &self.unexplained)
            .field("resent", &self.resent)
            .field("stats", &self.stats)
            .finish()
    }
}

impl fmt::Debug for StepRules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A regex rule's expression holds response text: kinds only.
        let kinds: Vec<&str> = self.extract.iter().map(|e| e.from.name()).collect();
        let at: Vec<&str> = self.substitute.iter().map(|s| s.at.as_str()).collect();
        f.debug_struct("StepRules")
            .field("extract", &kinds)
            .field("substitute", &at)
            .finish()
    }
}

impl fmt::Debug for Explained {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Explained")
            .field("step", &self.step)
            .field("location", &self.location)
            .field("name", &self.name)
            .field("occurrence", &self.occurrence)
            .field("len", &self.len)
            .field("source_step", &self.source_step)
            .field("from", &self.from)
            .field("variable", &self.variable)
            .field("cookie_jar", &self.cookie_jar)
            .field("alternatives", &self.alternatives)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Unexplained {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Unexplained")
            .field("step", &self.step)
            .field("location", &self.location)
            .field("name", &self.name)
            .field("occurrence", &self.occurrence)
            .field("len", &self.value.len())
            .field("credential_name", &self.credential_name)
            .field("why", &self.why)
            .finish_non_exhaustive()
    }
}

/// Explains the values of later requests from earlier responses (module
/// doc). Never panics; bounded work (module doc, "Bounds").
#[must_use]
pub fn correlate(exchanges: &[Exchange<'_>]) -> Correlation {
    let considered = exchanges.get(..MAX_EXCHANGES).unwrap_or(exchanges);
    let mut stats = Stats {
        exchanges: considered.len(),
        ignored: exchanges.len() - considered.len(),
        limited: exchanges.len() > considered.len(),
        ..Stats::default()
    };
    let mut found = gather::candidates(considered, &mut stats);
    gather::sources(considered, &mut found, &mut stats);
    let paths: Vec<&[u8]> = considered.iter().map(|e| e.request.path).collect();
    let (steps, explained, unexplained, resent) = resolve::resolve(&found, &paths, &mut stats);
    Correlation {
        steps,
        explained,
        unexplained,
        resent,
        stats,
    }
}

/// What `rule` reads from `reply`, or `None` when it finds nothing.
///
/// Reads at most [`EXTRACT_MAX_BODY`] of the body, by the meaning
/// `core::macros` gives each [`ExtractFrom`]: the reader correlation checks
/// its rules with, for the macro runner to share.
#[must_use]
pub fn extract_value(rule: &Extract, reply: &Reply<'_>) -> Option<String> {
    extract::View::new(reply.headers, reply.body, EXTRACT_MAX_BODY).extract(rule)
}

/// bn-3gsw1: what `rule` reads from `reply`, exactly ([`Exact`]).
///
/// It reads where [`extract_value`] reads: the same rule, the same body bound, nothing
/// trimmed or made text. `None` when it finds nothing, an empty value or a
/// JSON `null`.
#[must_use]
pub fn extract_exact(rule: &Extract, reply: &Reply<'_>) -> Option<Exact> {
    extract::View::new(reply.headers, reply.body, EXTRACT_MAX_BODY).exact(rule)
}
