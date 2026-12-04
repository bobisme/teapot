//! `--at` specs: which points of a request a command writes to.
//!
//! [`Spec::parse`] reads one spec; [`select`] resolves a list of them
//! against the points of a request ([`super::points`]) and names near
//! matches when one finds nothing. `fuzz start --at`, `scan start --points`
//! and `flows race` take the same text ([`HELP`]).
//!
//! The `§marker§` raw request template is [`Template`] (`spec/template.rs`).
//!
//! # Grammar
//!
//! ```text
//! spec     = "all"                      ; every point, nested ones included
//!          / "class:" class *( "," class )   ; query body path cookie header ambient
//!          / "location:" location       ; every point of one location
//!          / point-id                   ; as `points list` prints it: p1:query:id
//!          / chain                      ; the id without `p1:`, written by hand
//! chain    = step *( ">" encoding ">" step )
//! step     = "query:" name [ "#" n ]    ; query:id  query:tag#1 (second `tag`)
//!          / "form:" name [ "#" n ]
//!          / "multipart:" name [ "#" n ]
//!          / "cookie:" name [ "#" n ]
//!          / "header:" name [ "#" n ]   ; any case: header:X-Api
//!          / "json:" json-path          ; json:user.role  json:items[0].qty  json:$.a
//!          / "xml:" xml-path            ; xml:/a/b  xml:/a/b[2]  xml:/a/@id
//!          / "path:" n                  ; path:2, the 2nd segment (1-based)
//! ```
//!
//! * A **hand-written** step is plain text: `query:user name` is the parameter
//!   `user name`. A **`p1:` id** is the printed (escaped) form and is
//!   compared as it is. `#n` counts earlier copies of the name (`tag#1` is
//!   the second `tag`); a name that itself holds `#` or `>` must be written
//!   as its id.
//! * `cookie:data>base64>json:$.role` is a nested point: the value of cookie
//!   `data`, decoded as `base64`, its JSON `role`. Encodings are `base64`,
//!   `text` and `jwt` (`nested::Encoding`).
//! * Specs are a union: each must match at least one point; the points come
//!   back in the request's order, once each.
//!
//! # No match
//!
//! A spec that selects nothing is an error ([`SelectError::NoMatch`]) that
//! names up to three near ids (by edit distance on the same location, so
//! `query:idd` offers `p1:query:id`) and some of the ids the request has.
//! It never silently selects nothing.
//!
//! # The cap
//!
//! One call selects at most `max` points ([`DEFAULT_MAX_SELECTED`] = 256 by
//! default, never over [`MAX_SELECTED`] = 512, the most points a request has).
//! More is [`SelectError::TooMany`], not a silent cut: narrow the spec.
//!
//! # Points a spec does not choose for you
//!
//! `all` and `class:`/`location:` include a configured header the request
//! does not carry (a point with [`Point::present`] false: writing adds it)
//! and read-only JWT points (written only with the `jwt` option, else
//! reported as skipped). Filter on those fields when that is not wanted.
//!
//! Owner: bn-3ig5 (M5, notes/m5-layout.md).

pub mod template;
#[cfg(test)]
mod tests;

use std::fmt;

use super::{
    Address, JsonPath, Location, MAX_POINTS, Point, PointClass, PointId, Step, nested::Encoding,
};
use crate::filter::error::nearest;

pub use template::{Position, Template, TemplateError};

/// Most points one call selects unless the caller says otherwise.
pub const DEFAULT_MAX_SELECTED: usize = 256;

/// Most points one call may select: the most points a request has.
pub const MAX_SELECTED: usize = MAX_POINTS;

/// Most specs in one list.
pub const MAX_SPECS: usize = 64;

/// Longest spec, in bytes.
pub const MAX_SPEC_LEN: usize = 512;

/// Most near ids an error names.
const NEAR: usize = 3;

/// Most ids of the request an error lists.
const AVAILABLE: usize = 8;

/// The `--at` help text, for every command that takes it.
pub const HELP: &str = "\
--at SPEC selects where the payload goes (repeatable; a union):
  query:id  form:name  cookie:sid  header:X-Api   a named value (name#1 = the 2nd copy)
  json:user.role  json:items[0].qty               a JSON value
  xml:/a/b  xml:/a/b[2]  xml:/a/@id               an XML element or attribute
  path:2                                          the 2nd path segment (1-based)
  multipart:avatar                                a multipart part (a file part: its file name)
  cookie:data>base64>json:$.role                  a value inside an encoding (base64, text, jwt)
  p1:query:id                                     a point id, as `points list` prints it
  class:query,body  location:json  all           many points at once
A spec that matches nothing is an error naming the nearest points. At most 256
points per call (narrow the spec). A payload goes in as given; only the bytes
the location cannot carry are escaped, and the result says how many.
A point inside a JWT payload is read-only; with the jwt option only the payload
segment changes and the signature no longer matches: that is what is tested.";

/// What a spec chooses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector {
    /// Every point.
    All,
    /// One point, by id.
    Id(PointId),
    /// The points of these classes.
    Classes(Vec<PointClass>),
    /// The points of one location.
    Location(Location),
}

/// One `--at` spec: the text as given and what it chooses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    /// The text as given (at most [`MAX_SPEC_LEN`] bytes), for messages.
    pub text: String,
    /// What it chooses.
    pub selector: Selector,
}

impl fmt::Display for Spec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// Text that is not a spec.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SpecError {
    /// An empty spec.
    #[error("empty --at spec (try query:NAME, json:PATH, class:query or all)")]
    Empty,
    /// Over [`MAX_SPEC_LEN`].
    #[error("--at spec is longer than {MAX_SPEC_LEN} bytes")]
    TooLong,
    /// More than [`MAX_SPECS`] specs.
    #[error("more than {MAX_SPECS} --at specs")]
    TooMany,
    /// Not `all`, `class:`, `location:`, an id or a location name.
    #[error(
        "unknown --at kind {given:?}{} (one of query, form, json, xml, multipart, cookie, header, path, class, location, all)",
        nearest.map_or_else(String::new, |n| format!("; did you mean {n:?}?"))
    )]
    UnknownKind {
        /// What was given before the first `:` (at most 32 characters).
        given: String,
        /// The nearest kind.
        nearest: Option<&'static str>,
    },
    /// The part after the location is not an address of it.
    #[error("--at {spec:?}: {reason}")]
    BadAddress {
        /// The spec (at most 80 characters).
        spec: String,
        /// What is wrong.
        reason: String,
    },
    /// A `p1:` text that is not an id.
    #[error(transparent)]
    BadId(#[from] super::BadPointId),
    /// A `class:` list that is not classes.
    #[error(transparent)]
    BadClass(#[from] super::ClassError),
}

/// Why a list of specs chose no usable points.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SelectError {
    /// A spec chose no point of this request.
    #[error(
        "--at {spec:?} matches no point of this request{}{}",
        near_text(near),
        available_text(available)
    )]
    NoMatch {
        /// The spec as given (at most 80 characters).
        spec: String,
        /// Up to three ids close to it, nearest first.
        near: Vec<String>,
        /// Some ids the request does have (when none is near).
        available: Vec<String>,
    },
    /// The specs chose more points than the call may write.
    #[error(
        "--at chose {selected} points, more than the {limit} one call may write: narrow it (a class: or location: spec, or a name)"
    )]
    TooMany {
        /// How many were chosen.
        selected: usize,
        /// The limit.
        limit: usize,
    },
}

fn near_text(near: &[String]) -> String {
    if near.is_empty() {
        String::new()
    } else {
        format!("; did you mean {}?", near.join(" or "))
    }
}

fn available_text(available: &[String]) -> String {
    if available.is_empty() {
        String::new()
    } else {
        format!(" (it has {})", available.join(", "))
    }
}

/// The kinds a spec starts with, for the nearest-name hint.
const KINDS: &[&str] = &[
    "query",
    "form",
    "json",
    "xml",
    "multipart",
    "cookie",
    "header",
    "path",
    "class",
    "location",
    "all",
];

impl Spec {
    /// Parses one spec (module doc, "Grammar").
    ///
    /// # Errors
    ///
    /// [`SpecError`]: empty, too long, an unknown kind (with the nearest),
    /// an address the location does not take, a bad id or class.
    pub fn parse(text: &str) -> Result<Self, SpecError> {
        let text = text.trim();
        if text.is_empty() {
            return Err(SpecError::Empty);
        }
        if text.len() > MAX_SPEC_LEN {
            return Err(SpecError::TooLong);
        }
        let selector = if text.eq_ignore_ascii_case("all") {
            Selector::All
        } else if let Some(list) = text.strip_prefix("class:") {
            Selector::Classes(PointClass::parse_list(list)?)
        } else if let Some(name) = text.strip_prefix("location:") {
            Selector::Location(location_named(name.trim(), text)?)
        } else if text.starts_with("p1:") {
            Selector::Id(text.parse()?)
        } else {
            Selector::Id(chain(text)?)
        };
        Ok(Self {
            text: text.to_owned(),
            selector,
        })
    }

    /// Parses a list: each item one spec. Items are not split on commas
    /// (`class:` takes its own list).
    ///
    /// # Errors
    ///
    /// [`SpecError::TooMany`] past [`MAX_SPECS`], or the first bad spec.
    pub fn parse_all<I, S>(texts: I) -> Result<Vec<Self>, SpecError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut out = Vec::new();
        for text in texts {
            if out.len() >= MAX_SPECS {
                return Err(SpecError::TooMany);
            }
            out.push(Self::parse(text.as_ref())?);
        }
        Ok(out)
    }

    /// Whether `point` is chosen.
    #[must_use]
    pub fn matches(&self, point: &Point) -> bool {
        match &self.selector {
            Selector::All => true,
            Selector::Id(id) => &point.id == id,
            Selector::Classes(classes) => classes.contains(&point.class),
            Selector::Location(location) => point.location == *location,
        }
    }
}

fn clip(text: &str, max: usize) -> String {
    // bn-13yf: never cut before the record: a long text that could hide a
    // credential is withheld whole.
    crate::redact::cut_for_message(text, max)
}

fn location_named(name: &str, spec: &str) -> Result<Location, SpecError> {
    Location::ALL
        .iter()
        .copied()
        .find(|l| l.as_str().eq_ignore_ascii_case(name))
        .ok_or_else(|| SpecError::BadAddress {
            spec: clip(spec, 80),
            reason: format!(
                "{:?} is not a location (one of {})",
                clip(name, 32),
                Location::ALL
                    .iter()
                    .map(|l| l.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        })
}

/// `name` or `name#n` into the name and the occurrence.
fn name_occurrence(text: &str) -> (&str, usize) {
    if let Some((name, n)) = text.rsplit_once('#')
        && !name.is_empty()
        && !n.is_empty()
        && n.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = n.parse::<usize>()
    {
        return (name, n);
    }
    (text, 0)
}

fn bad(spec: &str, reason: impl Into<String>) -> SpecError {
    SpecError::BadAddress {
        spec: clip(spec, 80),
        reason: reason.into(),
    }
}

/// One `location:address` step.
fn step(text: &str, whole: &str) -> Result<Step, SpecError> {
    let Some((kind, address)) = text.split_once(':') else {
        return Err(bad(
            whole,
            format!(
                "{:?} is not `location:address` (query:id, json:a.b, path:2 ...)",
                clip(text, 40)
            ),
        ));
    };
    let lowered = kind.trim().to_ascii_lowercase();
    let location = Location::ALL
        .iter()
        .copied()
        .find(|l| *l != Location::Nested && l.as_str() == lowered)
        .ok_or_else(|| SpecError::UnknownKind {
            given: clip(kind, 32),
            nearest: nearest(&lowered, KINDS.iter().copied()),
        })?;
    if address.is_empty() {
        return Err(bad(
            whole,
            format!("{location} needs an address after the colon"),
        ));
    }
    let address = match location {
        Location::Query | Location::Form | Location::Multipart | Location::Cookie => {
            let (name, occurrence) = name_occurrence(address);
            Address::Name {
                name: name.to_owned(),
                occurrence,
            }
        }
        Location::Header => {
            let (name, occurrence) = name_occurrence(address);
            Address::Name {
                name: name.to_ascii_lowercase(),
                occurrence,
            }
        }
        Location::Json => Address::Json {
            path: JsonPath::parse(address)
                .map_err(|e| bad(whole, format!("not a JSON path: {e}")))?,
        },
        Location::Xml => Address::Xml {
            path: address.to_owned(),
        },
        Location::Path => {
            let number = address
                .parse::<usize>()
                .ok()
                .filter(|n| *n >= 1)
                .ok_or_else(|| bad(whole, "a path segment is a number from 1 (path:2)"))?;
            Address::Segment { number }
        }
        Location::Nested => {
            return Err(bad(whole, "nested is written as a chain: a>base64>json:b"));
        }
    };
    Ok(Step { location, address })
}

/// A hand-written step or chain as the id it names.
fn chain(text: &str) -> Result<PointId, SpecError> {
    let pieces: Vec<&str> = text.split('>').collect();
    if pieces.len().is_multiple_of(2) {
        return Err(bad(
            text,
            "a chain is step>encoding>step (cookie:data>base64>json:$.role)",
        ));
    }
    let mut current = step(pieces[0], text)?;
    for pair in pieces[1..].chunks(2) {
        let (encoding, inner) = (pair[0].trim().to_ascii_lowercase(), pair[1]);
        if Encoding::from_name(&encoding).is_none() {
            return Err(bad(
                text,
                format!(
                    "{:?} is not an encoding (one of {})",
                    clip(&encoding, 32),
                    Encoding::ALL.map(Encoding::as_str).join(", ")
                ),
            ));
        }
        let inner = step(inner, text)?;
        current = Step {
            location: Location::Nested,
            address: Address::Nested {
                outer: Box::new(current),
                encoding,
                inner: Box::new(inner),
            },
        };
    }
    Ok(PointId::of(current.location, &current.address))
}

/// The points `specs` choose, in the order of `points`, each once.
///
/// # Errors
///
/// [`SelectError::NoMatch`] for the first spec that chooses no point, with
/// near ids; [`SelectError::TooMany`] when more than `max` (at most
/// [`MAX_SELECTED`]) points are chosen.
pub fn select<'a>(
    points: &'a [Point],
    specs: &[Spec],
    max: usize,
) -> Result<Vec<&'a Point>, SelectError> {
    let limit = max.min(MAX_SELECTED);
    let mut chosen = vec![false; points.len()];
    for spec in specs {
        let mut any = false;
        for (at, point) in points.iter().enumerate() {
            if spec.matches(point) {
                chosen[at] = true;
                any = true;
            }
        }
        if !any {
            return Err(no_match(points, spec));
        }
    }
    let selected: Vec<&Point> = points
        .iter()
        .zip(&chosen)
        .filter_map(|(p, &yes)| yes.then_some(p))
        .collect();
    if selected.len() > limit {
        return Err(SelectError::TooMany {
            selected: selected.len(),
            limit,
        });
    }
    Ok(selected)
}

fn no_match(points: &[Point], spec: &Spec) -> SelectError {
    let spec_text = clip(&spec.text, 80);
    let ids: Vec<&str> = points.iter().map(|p| p.id.as_str()).collect();
    let (wanted, same_location): (String, Vec<&str>) = match &spec.selector {
        Selector::Id(id) => {
            let location = id
                .as_str()
                .strip_prefix("p1:")
                .and_then(|rest| rest.split_once(':'))
                .map(|(l, _)| l);
            (
                id.as_str().to_owned(),
                ids.iter()
                    .copied()
                    .filter(|candidate| {
                        location.is_some_and(|l| {
                            candidate.strip_prefix("p1:").is_some_and(|rest| {
                                rest.starts_with(l) && rest[l.len()..].starts_with(':')
                            })
                        })
                    })
                    .collect(),
            )
        }
        _ => (String::new(), Vec::new()),
    };
    let mut pool = same_location;
    let mut near = Vec::new();
    while near.len() < NEAR {
        let Some(best) = nearest(&wanted, pool.iter().copied()) else {
            break;
        };
        near.push(best.to_owned());
        pool.retain(|c| *c != best);
    }
    let available = if near.is_empty() {
        let source: Vec<&str> = if pool.is_empty() { ids } else { pool };
        source
            .into_iter()
            .take(AVAILABLE)
            .map(str::to_owned)
            .collect()
    } else {
        Vec::new()
    };
    SelectError::NoMatch {
        spec: spec_text,
        near,
        available,
    }
}
