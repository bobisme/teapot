//! The macro model.
//!
//! Plan 9.8, 13: `Macro { name, steps, verified }`, `Step
//! { request, extract, substitute, state_changing, compute }`, TOML to and
//! from text with unknown keys rejected. Credential values are never in a
//! macro: a cookie, `Authorization`, a configured sensitive field or a
//! value matching a session secret becomes a reference
//! (`{{session.cookie.sid}}`, `{{secret:alice.password}}`); a literal one is
//! refused on load. `verified.digest` is over the canonical TOML. Files are
//! read and written by `teapot_store::macros` (core touches no files).
//!
//! # Hostile input
//!
//! A macro file can come from someone else (a cloned repository's
//! `.teapot/macros/`). Core never panics on any [`Macro`] that deserialised,
//! and [`Macro::validate`] bounds every count and size:
//!
//! | Bound | Value |
//! |---|---|
//! | bytes in one file (checked by the store before parsing) | [`MAX_FILE_BYTES`] (1 MiB) |
//! | steps | [`MAX_STEPS`] (64) |
//! | headers per step | [`MAX_HEADERS`] (128) |
//! | bytes of a URL | [`MAX_URL_BYTES`] (16 KiB) |
//! | bytes of a header value | [`MAX_HEADER_VALUE_BYTES`] (16 KiB) |
//! | bytes of a body (text, or base64 decoded) | [`MAX_BODY_BYTES`] (512 KiB) |
//! | extract rules per step | [`MAX_EXTRACTS`] (32) |
//! | substitutions per step | [`MAX_SUBSTITUTES`] (64) |
//! | variables one `compute` sets | [`MAX_SETS`] (16) |
//! | bytes of an extract expression | [`MAX_EXPR_BYTES`] (1 KiB) |
//! | bracket depth of a CSS selector | [`MAX_SELECTOR_DEPTH`] (16) |
//! | compiled size of a regular expression | [`MAX_REGEX_SIZE`] (1 MiB) |
//! | references per template, bytes per reference, template depth | [`template::MAX_REFERENCES`] (256), [`template::MAX_REFERENCE_BYTES`] (256), 1 (references never nest) |
//! | bytes of a rendered template | [`template::MAX_RENDERED_BYTES`] (4 MiB) |
//!
//! References are defined in one place, [`template`]. A variable reference
//! to a variable no earlier step defines is refused by [`Macro::validate`];
//! a secret reference is checked against `project.db` by `macros check`
//! ([`Macro::secret_references`]); nothing ever renders as an empty string
//! because it is missing ([`template::RenderError::Missing`]).
//!
//! # The file
//!
//! ```toml
//! format = 1
//!
//! [[steps]]
//! state_changing = true
//!
//! [steps.request]
//! method = "POST"
//! url = "https://shop.test/login"
//! headers = [
//!     ["Content-Type", "application/x-www-form-urlencoded"],
//! ]
//! body = { text = "user=alice&password={{secret:alice.password}}" }
//!
//! [[steps.extract]]
//! name = "csrf"
//! from = "css_selector"
//! expr = "input[name=csrf]"
//!
//! [[steps]]
//! state_changing = true
//!
//! [steps.request]
//! method = "POST"
//! url = "https://shop.test/cart"
//! headers = [
//!     ["Cookie", "sid={{session.cookie.sid}}"],
//! ]
//! body = { text = "item=7&qty=1" }
//!
//! [[steps.substitute]]
//! at = "form:csrf"
//! value = "{{csrf}}"
//! ```
//!
//! The macro's name is its file's name (`checkout.toml` is `checkout`), so
//! [`Macro::name`] is not in the file. `[verified]` (`digest`, `at`) is
//! written by `macros verify`; the store clears it when the digest does not
//! match the macro as loaded. The digest is a check that the macro did not
//! change, not a signature: a file from someone else can claim it.
//!
//! # Run-time contract (for the runner and correlation)
//!
//! Per step, in order: `compute` runs (its command gets the variables so
//! far and must return a value for every name in `sets`); the request's URL,
//! header values and text body are rendered ([`StepRequest::render`]); each
//! substitution is rendered and applied as an edit ([`Sub::to_edit`]); the
//! request is sent; each extract rule reads the response and sets its
//! variable. An extract that finds nothing is an error that stops the run.
//! What each [`ExtractFrom`] reads is documented on it.
//!
//! Owner: bn-3k9g (M4, notes/m4-layout.md).

mod shape;
pub mod template;

use std::collections::BTreeSet;
use std::fmt;
use std::num::NonZeroU32;

use base64::Engine as _;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::edit::json_path::{self, JsonPath};
use crate::edit::parse::{check_cookie, check_header_value, check_path, parse_set};
use crate::edit::{Edit, Location, NoSources};
use crate::flow::FlowHttpVersion;
pub use template::{
    Piece, Reference, RenderError, Resolve, Template, TemplateError, TemplateErrorKind, escape,
};

/// The file format version this code reads and writes.
pub const FORMAT: u32 = 1;

/// Most bytes in one macro file.
pub const MAX_FILE_BYTES: usize = 1024 * 1024;

/// Most steps in one macro.
pub const MAX_STEPS: usize = 64;

/// Most headers in one step's request.
pub const MAX_HEADERS: usize = 128;

/// Most bytes in a URL template.
pub const MAX_URL_BYTES: usize = 16 * 1024;

/// Most bytes in one header value template.
pub const MAX_HEADER_VALUE_BYTES: usize = 16 * 1024;

/// Most bytes in a body (the text, or the decoded base64).
pub const MAX_BODY_BYTES: usize = 512 * 1024;

/// Most extract rules in one step.
pub const MAX_EXTRACTS: usize = 32;

/// Most substitutions in one step.
pub const MAX_SUBSTITUTES: usize = 64;

/// Most variables one `compute` sets.
pub const MAX_SETS: usize = 16;

/// Most bytes in an extract expression.
pub const MAX_EXPR_BYTES: usize = 1024;

/// Deepest nesting of `(` and `[` in a CSS selector.
pub const MAX_SELECTOR_DEPTH: usize = 16;

/// Largest compiled regular expression.
pub const MAX_REGEX_SIZE: usize = 1024 * 1024;

/// Longest method.
pub const MAX_METHOD_BYTES: usize = 32;

/// Longest macro name.
pub const MAX_MACRO_NAME: usize = 64;

/// Longest compute command name (as `t.command`).
pub const MAX_COMMAND_NAME: usize = 64;

/// The digest algorithm prefix of [`Verified::digest`].
pub const DIGEST_PREFIX: &str = "blake3:";

/// A macro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Macro {
    /// The name: the file's name without `.toml`; not written in the file.
    #[serde(skip)]
    pub name: String,
    /// The file format version: [`FORMAT`].
    pub format: u32,
    /// The steps, in order.
    pub steps: Vec<Step>,
    /// Set by `macros verify`; cleared when the macro changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified: Option<Verified>,
}

/// When and over what a macro was verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Verified {
    /// `blake3:` and 64 lowercase hex digits: the digest of the canonical
    /// TOML of the macro without `[verified]`.
    pub digest: String,
    /// When.
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "String", extend("format" = "date-time"))]
    pub at: OffsetDateTime,
}

/// One step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// True when sending this step changes state on the target (an order,
    /// a message). Required: a hand-written step says so either way.
    pub state_changing: bool,
    /// A Lua-defined command that computes values the rules cannot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute: Option<Compute>,
    /// The request.
    pub request: StepRequest,
    /// Values read from this step's response.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extract: Vec<Extract>,
    /// Values put into this step's request.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub substitute: Vec<Sub>,
}

/// A step's request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StepRequest {
    /// The recorded request protocol. Absent in older macro files, which
    /// keeps their established HTTP/1 behavior.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_version: Option<FlowHttpVersion>,
    /// The method.
    pub method: String,
    /// The absolute URL; its scheme and authority are literal.
    pub url: Template,
    /// The headers, in order, duplicates kept: `[name, value]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<HeaderLine>,
    /// The body; absent is empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Body>,
}

/// One header: `[name, value]`; the value is a template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HeaderLine(pub String, pub Template);

/// A body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Body {
    /// UTF-8 text, a template.
    Text(Template),
    /// Bytes, standard base64 with padding; no references.
    Base64(String),
}

/// A value read from a step's response into a variable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Extract {
    /// The variable it sets.
    pub name: String,
    /// Where it reads.
    pub from: ExtractFrom,
    /// What it reads there (see [`ExtractFrom`]).
    pub expr: String,
}

/// Where an extract rule reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExtractFrom {
    /// `expr` is a cookie name: the value of the last `Set-Cookie` of that
    /// name in the response.
    SetCookie,
    /// `expr` is a header name: the value of the first response header of
    /// that name.
    Header,
    /// `expr` is an RFC 6901 JSON pointer into the decoded body: a string
    /// as its text, anything else as its JSON text.
    JsonPointer,
    /// `expr` is a CSS selector over the HTML body (through `crate::html`):
    /// the first match's `value` attribute, else its `content` attribute,
    /// else its text.
    CssSelector,
    /// `expr` is a regular expression over the decoded body text: capture
    /// group 1 of the first match if the pattern has a group, else the
    /// whole match.
    Regex,
}

impl ExtractFrom {
    /// The name in the file.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SetCookie => "set_cookie",
            Self::Header => "header",
            Self::JsonPointer => "json_pointer",
            Self::CssSelector => "css_selector",
            Self::Regex => "regex",
        }
    }
}

/// A value put into a step's request before it is sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Sub {
    /// Where, in the edit language without `=value`: `json:a.b`, `json+:a`,
    /// `form:name`, `query:name`, `cookie:name`, `header:Name`, `path:`;
    /// `form#2:name` and `query#2:name` write the second field of a name
    /// that repeats and keep the others ([`SubAt::field`]).
    pub at: SubAt,
    /// The value, a template (usually `{{var}}`).
    pub value: Template,
}

/// A substitution's location, checked against the edit language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubAt {
    text: String,
    location: Location,
    /// `form#<n>:` and `query#<n>:`: the `n`th field of the name (bn-3pn5).
    nth: Option<NonZeroU32>,
}

/// A Lua-defined command that computes variables (plan 9.8, M4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Compute {
    /// The command, as `t.command` names it (`orders.sign`).
    pub command: String,
    /// The variables it sets; each must be returned by the command.
    pub sets: Vec<String>,
}

/// Where in a macro something is: a step (1-based) and a field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    /// The step, from 1; `None` for the macro as a whole.
    pub step: Option<usize>,
    /// The field (`url`, `header Authorization`, `body`, ...), escaped.
    pub field: String,
}

impl Site {
    fn new(step: usize, field: impl Into<String>) -> Self {
        Self {
            step: Some(step + 1),
            field: field.into(),
        }
    }

    fn whole(field: &str) -> Self {
        Self {
            step: None,
            field: field.to_owned(),
        }
    }

    /// `header <name>`, the name escaped and clipped.
    #[must_use]
    pub fn header(step: usize, name: &str) -> Self {
        Self::new(step, format!("header {}", template::clip(name)))
    }
}

impl fmt::Display for Site {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.step {
            Some(step) => write!(f, "step {step}, {}", self.field),
            None => f.write_str(&self.field),
        }
    }
}

/// A macro that breaks a rule of the model.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{site}: {kind}")]
pub struct Problem {
    /// Where.
    pub site: Site,
    /// What.
    pub kind: ProblemKind,
}

/// What rule a macro breaks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProblemKind {
    /// A format this code does not read.
    #[error("format {0} is not known; this teapot reads format {FORMAT}")]
    Format(u32),
    /// No steps.
    #[error("a macro needs at least one step ([[steps]])")]
    NoSteps,
    /// Over a count bound.
    #[error("more than {limit} {what}")]
    TooMany {
        /// What is counted.
        what: &'static str,
        /// The bound.
        limit: usize,
    },
    /// Over a size bound.
    #[error("longer than {limit} bytes")]
    TooLong {
        /// The bound.
        limit: usize,
    },
    /// A name breaks its rule.
    #[error("bad name `{name}`: {rule}")]
    BadName {
        /// The name, clipped and escaped.
        name: String,
        /// The rule.
        rule: &'static str,
    },
    /// A byte that the field may not hold (a control byte, a space).
    #[error("byte 0x{byte:02x} is not allowed here")]
    BadByte {
        /// The byte.
        byte: u8,
    },
    /// The URL is not an absolute http(s) URL with a literal authority.
    #[error(
        "the URL must be absolute (`http://` or `https://`) and its scheme and host must be written out, not referenced (references may follow the first `/`, `?` or `#`)"
    )]
    Url,
    /// The base64 body does not decode.
    #[error("the base64 body does not decode: {0}")]
    Base64(String),
    /// A variable used before any step defines it.
    #[error("{reference} is not defined before this step; {hint}")]
    Undefined {
        /// The reference.
        reference: String,
        /// Where it could come from.
        hint: &'static str,
    },
    /// An extract expression that does not fit its kind.
    #[error("bad {from} expression: {why}")]
    Expr {
        /// The kind.
        from: &'static str,
        /// Why.
        why: String,
    },
    /// `verified.digest` is malformed.
    #[error("the digest must be `blake3:` and 64 lowercase hex digits")]
    Digest,
}

/// Why a substitution could not become an edit at run time. Never holds
/// the value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SubError {
    /// The value is not UTF-8 and the location needs text.
    #[error("the value for {at} is not UTF-8")]
    NotText {
        /// The location.
        at: String,
    },
    /// The value has a byte the location cannot hold.
    #[error("the value for {at} cannot be written there: {what}")]
    Unwritable {
        /// The location.
        at: String,
        /// The rule it breaks.
        what: &'static str,
    },
}

impl Macro {
    /// A macro of `steps`, unverified.
    #[must_use]
    pub fn new(name: impl Into<String>, steps: Vec<Step>) -> Self {
        Self {
            name: name.into(),
            format: FORMAT,
            steps,
            verified: None,
        }
    }

    /// Checks every rule of the model that needs no other data: format,
    /// bounds, names, URLs, extract expressions, and that each variable is
    /// defined before the step that uses it. Never panics.
    ///
    /// # Errors
    ///
    /// The first [`Problem`], with its step and field.
    pub fn validate(&self) -> Result<(), Problem> {
        if self.format != FORMAT {
            return Err(Problem {
                site: Site::whole("format"),
                kind: ProblemKind::Format(self.format),
            });
        }
        if self.steps.is_empty() {
            return Err(Problem {
                site: Site::whole("steps"),
                kind: ProblemKind::NoSteps,
            });
        }
        if self.steps.len() > MAX_STEPS {
            return Err(Problem {
                site: Site::whole("steps"),
                kind: ProblemKind::TooMany {
                    what: "steps",
                    limit: MAX_STEPS,
                },
            });
        }
        if let Some(v) = &self.verified
            && !is_digest(&v.digest)
        {
            return Err(Problem {
                site: Site::whole("verified.digest"),
                kind: ProblemKind::Digest,
            });
        }
        let mut defined: BTreeSet<&str> = BTreeSet::new();
        for (i, step) in self.steps.iter().enumerate() {
            validate_step(i, step, &mut defined)?;
        }
        Ok(())
    }

    /// Every reference in the macro, with where it is.
    #[must_use]
    pub fn references(&self) -> Vec<(Site, &Reference)> {
        let mut out = Vec::new();
        for (i, step) in self.steps.iter().enumerate() {
            for (site, t) in step.templates(i) {
                for r in t.references() {
                    out.push((site.clone(), r));
                }
            }
        }
        out
    }

    /// The distinct `(session, name)` pairs of `{{secret:...}}` references:
    /// what `macros check` looks up in `session_secrets`.
    #[must_use]
    pub fn secret_references(&self) -> BTreeSet<(&str, &str)> {
        self.references()
            .into_iter()
            .filter_map(|(_, r)| match r {
                Reference::Secret { session, name } => Some((session.as_str(), name.as_str())),
                _ => None,
            })
            .collect()
    }

    /// The steps (from 1) marked `state_changing`.
    #[must_use]
    pub fn state_changing_steps(&self) -> Vec<usize> {
        self.steps
            .iter()
            .enumerate()
            .filter(|(_, s)| s.state_changing)
            .map(|(i, _)| i + 1)
            .collect()
    }
}

impl Step {
    /// Every template of the step with its site, in file order.
    #[must_use]
    pub fn templates(&self, index: usize) -> Vec<(Site, &Template)> {
        let mut out = vec![(Site::new(index, "url"), &self.request.url)];
        for HeaderLine(name, value) in &self.request.headers {
            out.push((Site::header(index, name), value));
        }
        if let Some(Body::Text(t)) = &self.request.body {
            out.push((Site::new(index, "body"), t));
        }
        for sub in &self.substitute {
            out.push((
                Site::new(
                    index,
                    format!("substitute {}", template::clip(sub.at.as_str())),
                ),
                &sub.value,
            ));
        }
        out
    }
}

fn validate_step<'a>(
    i: usize,
    step: &'a Step,
    defined: &mut BTreeSet<&'a str>,
) -> Result<(), Problem> {
    let at = |field: &str, kind| Problem {
        site: Site::new(i, field),
        kind,
    };
    validate_request(i, &step.request)?;
    // Compute: its variables are defined for this step on.
    if let Some(c) = &step.compute {
        if !is_command_name(&c.command) {
            return Err(at(
                "compute.command",
                ProblemKind::BadName {
                    name: template::clip(&c.command),
                    rule: "dotted lowercase words such as `orders.sign` (letters, digits and `-`, each word starting with a letter; at most 4 words and 64 characters)",
                },
            ));
        }
        if c.sets.is_empty() || c.sets.len() > MAX_SETS {
            return Err(at(
                "compute.sets",
                ProblemKind::TooMany {
                    what: "variables (and at least one)",
                    limit: MAX_SETS,
                },
            ));
        }
        for name in &c.sets {
            template::check_var(name).map_err(|k| at("compute.sets", var_problem(k)))?;
            defined.insert(name);
        }
    }
    // Substitutions.
    if step.substitute.len() > MAX_SUBSTITUTES {
        return Err(at(
            "substitute",
            ProblemKind::TooMany {
                what: "substitutions",
                limit: MAX_SUBSTITUTES,
            },
        ));
    }
    // Every variable reference is defined by now.
    for (site, t) in step.templates(i) {
        for r in t.references() {
            if let Reference::Var(name) = r
                && !defined.contains(name.as_str())
            {
                return Err(Problem {
                    site,
                    kind: ProblemKind::Undefined {
                        reference: r.to_string(),
                        hint: "a variable is set by an earlier step's [[steps.extract]] or by this or an earlier step's compute.sets",
                    },
                });
            }
        }
    }
    // Extract: defined for the steps after this one.
    if step.extract.len() > MAX_EXTRACTS {
        return Err(at(
            "extract",
            ProblemKind::TooMany {
                what: "extract rules",
                limit: MAX_EXTRACTS,
            },
        ));
    }
    for e in &step.extract {
        let site = || Site::new(i, format!("extract {}", template::clip(&e.name)));
        template::check_var(&e.name).map_err(|k| Problem {
            site: site(),
            kind: var_problem(k),
        })?;
        check_expr(e.from, &e.expr).map_err(|why| Problem {
            site: site(),
            kind: ProblemKind::Expr {
                from: e.from.name(),
                why,
            },
        })?;
    }
    for e in &step.extract {
        defined.insert(&e.name);
    }
    Ok(())
}

/// The method, URL, headers and body of step `i`.
fn validate_request(i: usize, req: &StepRequest) -> Result<(), Problem> {
    let at = |field: &str, kind| Problem {
        site: Site::new(i, field),
        kind,
    };
    // Method.
    if req.method.is_empty()
        || req.method.len() > MAX_METHOD_BYTES
        || !req.method.bytes().all(template::is_tchar)
    {
        return Err(at(
            "method",
            ProblemKind::BadName {
                name: template::clip(&req.method),
                rule: "an HTTP token of 1 to 32 bytes",
            },
        ));
    }
    // URL.
    if req.url.as_str().len() > MAX_URL_BYTES {
        return Err(at(
            "url",
            ProblemKind::TooLong {
                limit: MAX_URL_BYTES,
            },
        ));
    }
    if let Some(byte) = first_bad_byte(&req.url.literal_text(), true) {
        return Err(at("url", ProblemKind::BadByte { byte }));
    }
    if !literal_authority(&req.url) {
        return Err(at("url", ProblemKind::Url));
    }
    // Headers.
    if req.headers.len() > MAX_HEADERS {
        return Err(at(
            "headers",
            ProblemKind::TooMany {
                what: "headers",
                limit: MAX_HEADERS,
            },
        ));
    }
    for HeaderLine(name, value) in &req.headers {
        let site = || Site::header(i, name);
        if name.is_empty() || name.len() > 128 || !name.bytes().all(template::is_tchar) {
            return Err(Problem {
                site: site(),
                kind: ProblemKind::BadName {
                    name: template::clip(name),
                    rule: "an HTTP token of 1 to 128 bytes",
                },
            });
        }
        if value.as_str().len() > MAX_HEADER_VALUE_BYTES {
            return Err(Problem {
                site: site(),
                kind: ProblemKind::TooLong {
                    limit: MAX_HEADER_VALUE_BYTES,
                },
            });
        }
        if let Some(byte) = first_bad_byte(&value.literal_text(), false) {
            return Err(Problem {
                site: site(),
                kind: ProblemKind::BadByte { byte },
            });
        }
    }
    // Body.
    match &req.body {
        Some(Body::Text(t)) if t.as_str().len() > MAX_BODY_BYTES => {
            return Err(at(
                "body",
                ProblemKind::TooLong {
                    limit: MAX_BODY_BYTES,
                },
            ));
        }
        Some(Body::Base64(b)) => {
            decode_base64(b).map_err(|kind| at("body", kind))?;
        }
        _ => {}
    }
    Ok(())
}

fn var_problem(kind: TemplateErrorKind) -> ProblemKind {
    match kind {
        TemplateErrorKind::BadName { name, rule, .. } => ProblemKind::BadName { name, rule },
        other => ProblemKind::Expr {
            from: "name",
            why: other.to_string(),
        },
    }
}

/// The first byte not allowed in a literal part: control bytes (but tab in
/// a header value), and in a URL also space.
fn first_bad_byte(text: &str, url: bool) -> Option<u8> {
    text.bytes()
        .find(|&b| (b < 0x20 && (url || b != b'\t')) || b == 0x7f || (url && b == b' '))
}

/// The URL's scheme and authority are literal: the first piece is literal,
/// starts with `http://` or `https://` and holds the whole authority.
fn literal_authority(url: &Template) -> bool {
    let first = match url.pieces().first() {
        Some(Piece::Literal(s)) => s.as_str(),
        _ => return false,
    };
    let rest = if let Some(r) = first.strip_prefix("https://") {
        r
    } else if let Some(r) = first.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    let only_piece = url.pieces().len() == 1;
    match rest.find(['/', '?', '#']) {
        Some(0) => false,
        Some(_) => true,
        None => only_piece && !rest.is_empty(),
    }
}

fn is_digest(d: &str) -> bool {
    d.strip_prefix(DIGEST_PREFIX).is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// A compute command name, by the rule of `t.command`
/// (`teapot_lua::api::command::bad_name`): dotted kebab words.
fn is_command_name(name: &str) -> bool {
    let word = |s: &str| {
        !s.is_empty()
            && !s.ends_with('-')
            && !s.contains("--")
            && s.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    name.len() <= MAX_COMMAND_NAME && name.split('.').count() <= 4 && name.split('.').all(word)
}

/// Decodes a base64 body, bounded.
///
/// # Errors
///
/// [`ProblemKind::TooLong`] or [`ProblemKind::Base64`].
pub fn decode_base64(text: &str) -> Result<Vec<u8>, ProblemKind> {
    if text.len() > MAX_BODY_BYTES.div_ceil(3) * 4 {
        return Err(ProblemKind::TooLong {
            limit: MAX_BODY_BYTES,
        });
    }
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|e| ProblemKind::Base64(e.to_string()))
}

/// Checks an extract expression for its kind: the one check of every
/// extract rule, a macro step's and (bn-3gsw1) a session's principal rule
/// (`crate::session::PrincipalRule`).
///
/// # Errors
///
/// Why the expression is refused.
pub fn check_expr(from: ExtractFrom, expr: &str) -> Result<(), String> {
    if expr.len() > MAX_EXPR_BYTES {
        return Err(format!("longer than {MAX_EXPR_BYTES} bytes"));
    }
    match from {
        ExtractFrom::SetCookie | ExtractFrom::Header => {
            if expr.is_empty() || expr.len() > 128 || !expr.bytes().all(template::is_tchar) {
                return Err("must be a cookie or header name (an HTTP token)".to_owned());
            }
        }
        ExtractFrom::JsonPointer => {
            if !(expr.is_empty() || expr.starts_with('/')) {
                return Err("a JSON pointer is empty or starts with `/` (RFC 6901)".to_owned());
            }
            let b = expr.as_bytes();
            for (n, &c) in b.iter().enumerate() {
                if c == b'~' && !matches!(b.get(n + 1), Some(b'0' | b'1')) {
                    return Err("`~` must be followed by `0` or `1` (RFC 6901)".to_owned());
                }
            }
        }
        ExtractFrom::CssSelector => {
            let mut depth = 0_usize;
            for c in expr.bytes() {
                match c {
                    b'(' | b'[' => {
                        depth += 1;
                        if depth > MAX_SELECTOR_DEPTH {
                            return Err(format!(
                                "nested deeper than {MAX_SELECTOR_DEPTH} brackets"
                            ));
                        }
                    }
                    b')' | b']' => depth = depth.saturating_sub(1),
                    _ => {}
                }
            }
            scraper::Selector::parse(expr)
                .map_err(|e| format!("not a CSS selector: {}", template::clip(&e.to_string())))?;
        }
        ExtractFrom::Regex => {
            regex::RegexBuilder::new(expr)
                .size_limit(MAX_REGEX_SIZE)
                .dfa_size_limit(MAX_REGEX_SIZE)
                .build()
                .map_err(|e| match e {
                    regex::Error::CompiledTooBig(_) => {
                        format!("compiles to more than {MAX_REGEX_SIZE} bytes")
                    }
                    other => format!("not a regular expression: {}", first_line(&other)),
                })?;
        }
    }
    Ok(())
}

fn first_line(e: &regex::Error) -> String {
    let text = e.to_string();
    template::clip(text.lines().last().unwrap_or_default().trim())
}

impl SubAt {
    /// Parses a location: `<location>:<path>` of the edit language, one of
    /// `json`, `json+`, `form`, `query`, `cookie`, `header` (with a path or
    /// name), or `path:` (the whole path).
    ///
    /// # Errors
    ///
    /// Why it is refused.
    pub fn parse(text: &str) -> Result<Self, String> {
        let refuse = |why: &str| {
            Err(format!(
                "bad substitution location `{}`: {why}",
                template::clip(text)
            ))
        };
        let Some((name, rest)) = text.split_once(':') else {
            return refuse(
                "write `json:<path>`, `json+:<path>`, `form:<name>`, `form#<n>:<name>`, `query:<name>`, `query#<n>:<name>`, `cookie:<name>`, `header:<Name>` or `path:`",
            );
        };
        let (name, nth) = match name.split_once('#') {
            Some((name, n)) => {
                let Some(n) = n
                    .parse::<NonZeroU32>()
                    .ok()
                    .filter(|_| n.bytes().all(|b| b.is_ascii_digit()))
                else {
                    return refuse("`#<n>` takes a whole number from 1");
                };
                (name, Some(n))
            }
            None => (name, None),
        };
        let Some(location) = Location::from_name(name) else {
            return refuse("unknown location");
        };
        if nth.is_some() && !matches!(location, Location::Form | Location::Query) {
            return refuse("`#<n>` follows only `form` or `query`");
        }
        let probe = match location {
            Location::Path if rest.is_empty() => "path:=/x".to_owned(),
            Location::Path => return refuse("`path:` takes no path (it sets the whole path)"),
            Location::Json
            | Location::JsonAdd
            | Location::Form
            | Location::Query
            | Location::Cookie
            | Location::Header => {
                let json = matches!(location, Location::Json | Location::JsonAdd);
                if rest.is_empty() || (!json && rest.contains('=')) {
                    return refuse("needs a name or path after the colon, with no `=`");
                }
                format!("{text}=x")
            }
            _ => return refuse("a substitution sets a value; it cannot remove or set the method"),
        };
        parse_set(&probe, &mut NoSources).map_err(|e| {
            format!(
                "bad substitution location `{}`: {}",
                template::clip(text),
                e.kind
            )
        })?;
        Ok(Self {
            text: text.to_owned(),
            location,
            nth,
        })
    }

    /// Where a substitution writes occurrence `occurrence` (from 0) of the
    /// field `name` at `location` (`form`, `query`, `cookie` or `header`)
    /// of a request that holds `count` fields of that name (bn-3pn5).
    ///
    /// `form:name` sets the first field of a name and removes the others,
    /// and `cookie:` and `header:` do the same, so they are right only for
    /// a name sent once. A form or query name sent more than once is
    /// written `form#<n>:name`, which sets that one field and keeps the
    /// others; every substitution of such a name must be written so. A
    /// repeated cookie or header has none: `None`, as for a location no
    /// substitution writes.
    #[must_use]
    pub fn field(location: Location, name: &str, occurrence: usize, count: usize) -> Option<Self> {
        let word = match location {
            Location::Form | Location::Query | Location::Cookie | Location::Header => {
                location.name()
            }
            _ => return None,
        };
        let text = if count <= 1 && occurrence == 0 {
            format!("{word}:{name}")
        } else if matches!(location, Location::Form | Location::Query) && occurrence < count {
            let nth = u32::try_from(occurrence).ok()?.checked_add(1)?;
            format!("{word}#{nth}:{name}")
        } else {
            return None;
        };
        Self::parse(&text).ok()
    }

    /// Where a substitution writes parameter `p` of a request whose
    /// parameters are `params` (bn-3pn5): [`SubAt::field`] for a query,
    /// form, cookie or header field, counted in `params`; `json:<path>` for
    /// a JSON value whose path is sent once. `None` for any other place (a
    /// multipart part, a path segment).
    #[must_use]
    pub fn for_param(params: &[crate::shape::Param], p: &crate::shape::Param) -> Option<Self> {
        use crate::shape::Location as At;
        let count = params
            .iter()
            .filter(|q| {
                q.location == p.location
                    && if p.location == At::Header {
                        q.name.eq_ignore_ascii_case(&p.name)
                    } else {
                        q.name == p.name
                    }
            })
            .count();
        let location = match p.location {
            At::Query => Location::Query,
            At::Form => Location::Form,
            At::Cookie => Location::Cookie,
            At::Header => Location::Header,
            At::Json if p.occurrence == 0 && count == 1 => {
                return Self::parse(&format!("json:{}", p.json_path.as_ref()?)).ok();
            }
            _ => return None,
        };
        Self::field(location, &p.name, p.occurrence, count)
    }

    /// For `form#<n>:` and `query#<n>:`, `n`: which field of the name, from
    /// 1. `None` for the first field with the others removed.
    #[must_use]
    pub const fn nth(&self) -> Option<NonZeroU32> {
        self.nth
    }

    /// The text as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The edit-language location.
    #[must_use]
    pub const fn location(&self) -> Location {
        self.location
    }

    /// The name or path after the colon.
    #[must_use]
    pub fn path(&self) -> &str {
        self.text.split_once(':').map_or("", |(_, p)| p)
    }
}

impl Serialize for SubAt {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.text)
    }
}

impl<'de> Deserialize<'de> for SubAt {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for SubAt {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "SubAt".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        String::json_schema(generator)
    }
}

impl Sub {
    /// The edit that puts the rendered `value` at this location.
    ///
    /// For `json:` and `json+:` the value is a JSON string, unless `body`
    /// (the request body the edit applies to) has a number or boolean at
    /// that path and the value is one too: then the type is kept.
    ///
    /// # Errors
    ///
    /// [`SubError`] when the value cannot be written there; it never holds
    /// the value.
    pub fn to_edit(&self, value: &[u8], body: Option<&[u8]>) -> Result<Edit, SubError> {
        let at = || template::clip(self.at.as_str());
        let text = || std::str::from_utf8(value).map_err(|_| SubError::NotText { at: at() });
        let unwritable = |what| SubError::Unwritable { at: at(), what };
        let name = self.at.path().to_owned();
        Ok(match self.at.location {
            Location::Json | Location::JsonAdd => {
                let path =
                    JsonPath::parse(self.at.path()).map_err(|_| unwritable("a JSON path"))?;
                let text = text()?;
                let keep_type = body.and_then(|doc| {
                    let span = json_path::locate(doc, &path).ok()?;
                    let old: serde_json::Value =
                        serde_json::from_slice(doc.get(span.start..span.end)?).ok()?;
                    let new: serde_json::Value = serde_json::from_str(text).ok()?;
                    let same = (old.is_number() && new.is_number())
                        || (old.is_boolean() && new.is_boolean());
                    same.then_some(new)
                });
                let value = keep_type.unwrap_or_else(|| serde_json::Value::String(text.to_owned()));
                if self.at.location == Location::Json {
                    Edit::Json { path, value }
                } else {
                    Edit::JsonAdd { path, value }
                }
            }
            Location::Form => match self.at.nth {
                Some(nth) => Edit::FormNth {
                    name,
                    nth,
                    value: text()?.to_owned(),
                },
                None => Edit::Form {
                    name,
                    value: text()?.to_owned(),
                },
            },
            Location::Query => match self.at.nth {
                Some(nth) => Edit::QueryNth {
                    name,
                    nth,
                    value: text()?.to_owned(),
                },
                None => Edit::Query {
                    name,
                    value: text()?.to_owned(),
                },
            },
            Location::Cookie => {
                let value = text()?;
                check_cookie(&name, value).map_err(|_| unwritable("a cookie value"))?;
                Edit::Cookie {
                    name,
                    value: value.to_owned(),
                }
            }
            Location::Path => {
                let value = text()?;
                check_path(value).map_err(|_| unwritable("a path"))?;
                Edit::Path {
                    value: value.to_owned(),
                }
            }
            _ => {
                let value = text()?;
                check_header_value(value).map_err(|_| unwritable("a header value"))?;
                Edit::Header {
                    name,
                    value: Some(value.to_owned()),
                }
            }
        })
    }
}

/// A step's request with every reference resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedRequest {
    /// The method.
    pub method: String,
    /// The absolute URL.
    pub url: Vec<u8>,
    /// The headers, in order.
    pub headers: Vec<(String, Vec<u8>)>,
    /// The body.
    pub body: Vec<u8>,
}

/// Why a step's request could not be rendered. Never holds a value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{site}: {kind}")]
pub struct StepRenderError {
    /// Where.
    pub site: Site,
    /// What.
    pub kind: StepRenderKind,
}

/// What went wrong rendering a step.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StepRenderKind {
    /// A reference could not be resolved, or the result is too large.
    #[error(transparent)]
    Render(#[from] RenderError),
    /// A resolved value put a byte where it cannot go (a line break in a
    /// header value, a space in the URL).
    #[error("a resolved value puts byte 0x{0:02x} where it is not allowed")]
    BadByte(u8),
    /// The base64 body does not decode.
    #[error(transparent)]
    Body(ProblemKind),
    /// The resolved values, together with the text around them, give the
    /// part another structure than inert placeholders do (review
    /// th-zea803): a delimiter made across pieces. The references are
    /// named; no value is ever shown.
    #[error(
        "the resolved values of {refs} change its structure (a delimiter or field the macro does not \
         have, made with the text around them); it was not sent",
        refs = names(.0)
    )]
    Shape(Vec<Reference>),
}

/// The references, for people.
fn names(references: &[Reference]) -> String {
    references
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Refuses `template` rendered as `real` when an inert rendering of it has
/// another structure ([`shape`], review th-zea803), or when either cannot
/// be read whole (reviews th-2ktg6t, th-3tu89g: fails closed). `lenient`:
/// two renderings that are both unread are the same (a body with no type
/// that is not JSON either way, which the redactor masks whole).
fn same_shape<T: PartialEq>(
    template: &Template,
    resolver: &dyn Resolve,
    real: &[u8],
    structure: impl Fn(&[u8]) -> Option<T>,
    lenient: bool,
) -> Result<(), StepRenderKind> {
    if !template.has_references() {
        return Ok(());
    }
    // Review th-2318ys: two inert renderings, each compared. Review
    // th-196jzg: read in order, the first, the second, then the real one,
    // stopping at the first that differs or is unread (unless all three
    // are unread and `lenient`).
    let first = template
        .render_placeholder(resolver, false)
        .map_err(StepRenderKind::Render)?;
    let first = structure(&first);
    let second = template
        .render_placeholder(resolver, true)
        .map_err(StepRenderKind::Render)?;
    if structure(&second) == first && (first.is_some() || lenient) && structure(real) == first {
        return Ok(());
    }
    let mut refs: Vec<Reference> = Vec::new();
    for r in template.references() {
        if !refs.contains(r) {
            refs.push(r.clone());
        }
    }
    Err(StepRenderKind::Shape(refs))
}

/// The references a substitution of a step writes again, encoded, as its
/// whole value (bn-2k90, review th-1s4upd).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rewritten {
    /// By a `form:` or `json:` substitution: written encoded in the body.
    pub body: Vec<Reference>,
    /// By a `query:` substitution: written percent-encoded in a query value.
    pub query: Vec<Reference>,
}

impl Step {
    /// The references a substitution of this step writes again
    /// ([`Rewritten`]).
    #[must_use]
    pub fn rewritten_references(&self) -> Rewritten {
        let at = |locations: &[Location]| -> Vec<Reference> {
            self.substitute
                .iter()
                .filter(|s| locations.contains(&s.at.location()))
                .filter_map(|s| match s.value.pieces() {
                    [Piece::Ref(r)] => Some(r.clone()),
                    _ => None,
                })
                .collect()
        };
        Rewritten {
            body: at(&[Location::Form, Location::Json, Location::JsonAdd]),
            query: at(&[Location::Query]),
        }
    }
}

impl StepRequest {
    /// Renders the URL, the header values and the body with `resolver`.
    /// A resolved value may not add a control byte to a header value or a
    /// control byte or space to the URL (no header or request splitting),
    /// a `;` or `,` to a `Cookie` header, or a byte of the body's grammar
    /// to the body ([`template::Guard`], review th-1s4upd).
    ///
    /// # Errors
    ///
    /// The first [`StepRenderError`], with step `index` (0-based) named.
    pub fn render(
        &self,
        index: usize,
        resolver: &dyn Resolve,
    ) -> Result<RenderedRequest, StepRenderError> {
        self.render_rewritten(index, resolver, &Rewritten::default())
    }

    /// [`StepRequest::render`], with the references that a substitution of
    /// the step writes again ([`Step::rewritten_references`],
    /// [`template::Template::render_guarded`]).
    ///
    /// # Errors
    ///
    /// As [`StepRequest::render`].
    pub fn render_rewritten(
        &self,
        index: usize,
        resolver: &dyn Resolve,
        rewritten: &Rewritten,
    ) -> Result<RenderedRequest, StepRenderError> {
        let fail = |site: Site, kind| StepRenderError { site, kind };
        let url = self
            .url
            .render_url(resolver, &rewritten.query)
            .map_err(|e| fail(Site::new(index, "url"), e.into()))?;
        if let Some(&b) = url.iter().find(|&&b| b <= b' ' || b == 0x7f) {
            return Err(fail(Site::new(index, "url"), StepRenderKind::BadByte(b)));
        }
        // A variable that is the entire URL (a followed Location) is the
        // one reference whose value is a structure (review th-169bmk).
        if !matches!(self.url.pieces(), [Piece::Ref(Reference::Var(_))]) {
            same_shape(&self.url, resolver, &url, shape::url, false)
                .map_err(|k| fail(Site::new(index, "url"), k))?;
        }
        let mut headers = Vec::with_capacity(self.headers.len());
        for HeaderLine(name, value) in &self.headers {
            // bn-2k90 (review th-1s4upd): a reference in a Cookie header
            // may not add a cookie.
            let guard = if name.eq_ignore_ascii_case("cookie") {
                template::Guard::Cookie
            } else {
                template::Guard::None
            };
            let v = value
                .render_guarded(resolver, &guard, &[])
                .map_err(|e| fail(Site::header(index, name), e.into()))?;
            if let Some(&b) = v.iter().find(|&&b| (b < 0x20 && b != b'\t') || b == 0x7f) {
                return Err(fail(Site::header(index, name), StepRenderKind::BadByte(b)));
            }
            headers.push((name.clone(), v));
        }
        let body = match &self.body {
            None => Vec::new(),
            Some(Body::Text(t)) => {
                // bn-2k90 (review th-1s4upd): a reference may not hold a byte
                // of the body's grammar, chosen by the redactor's own gate.
                let types: Vec<&[u8]> = headers
                    .iter()
                    .filter(|(n, _)| n.eq_ignore_ascii_case("content-type"))
                    .map(|(_, v)| v.as_slice())
                    .collect();
                let guard = template::Guard::for_body(&types, t.literal_text().as_bytes());
                let body = t
                    .render_guarded(resolver, &guard, &rewritten.body)
                    .map_err(|e| fail(Site::new(index, "body"), e.into()))?;
                // A body the redactor masks whole is not compared; one
                // with no type is JSON only when it is JSON.
                if guard != template::Guard::None {
                    // The headers the redactor routes the body by.
                    let routed: crate::flow::Headers = headers
                        .iter()
                        .map(|(n, v)| (n.as_bytes(), v.as_slice()))
                        .collect();
                    same_shape(
                        t,
                        resolver,
                        &body,
                        |b| shape::body(&routed, b),
                        types.is_empty(),
                    )
                    .map_err(|k| fail(Site::new(index, "body"), k))?;
                }
                body
            }
            Some(Body::Base64(b)) => decode_base64(b)
                .map_err(|k| fail(Site::new(index, "body"), StepRenderKind::Body(k)))?,
        };
        Ok(RenderedRequest {
            method: self.method.clone(),
            url,
            headers,
            body,
        })
    }
}

/// Checks a macro name: 1 to 64 ASCII letters, digits, `-` and `_`,
/// starting with a letter or digit. It is the file's name without `.toml`.
///
/// # Errors
///
/// The rule, for people.
pub fn check_name(name: &str) -> Result<(), String> {
    let b = name.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= MAX_MACRO_NAME
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "bad macro name `{}`: use 1 to {MAX_MACRO_NAME} ASCII letters, digits, `-` and `_`, starting with a letter or digit",
            template::clip(name)
        ))
    }
}

#[cfg(test)]
mod tests;
