//! Noise classification at capture (plan 4, 6.6; bn-272e).
//!
//! A pure classifier over method, host, path, content type and destination
//! kind (in scope or not). Every flow gets one [`NoiseClass`]:
//!
//! | Class | What |
//! |---|---|
//! | `none` | Not noise. |
//! | `static` | Images, fonts, stylesheets and media, by response content type, or by the path's extension when there is no content type. |
//! | `telemetry` | Analytics, advertising and error-reporting beacons: hosts and paths from the bundled list ([`bundled`]). |
//! | `browser` | The browser's own background services: updates, Safe Browsing, connectivity checks, captive-portal probes, OCSP, account polling. |
//!
//! # Rules, in order ([`NoiseRules::classify`])
//!
//! 1. A host on `noise.never` is `none`, whatever else is true.
//! 2. A static asset is `static`, **in scope or not**: only a `GET` or `HEAD`
//!    (a `POST` of an image is an upload, not an asset), by content type when
//!    the response has one (a `404` page served at `/logo.png` is HTML and
//!    not static), else by the path's extension.
//! 3. An entry of `noise.extra` that matches gives its class. The person wrote
//!    it, so it applies in scope too.
//! 4. Traffic to a host in scope is `none`. This is what keeps a JSON beacon
//!    on the target visible: the bundled list never classes the target.
//! 5. Otherwise the bundled list: host entries (the host or a parent domain,
//!    with an optional path glob), then the path-only entries.
//!
//! JavaScript is never `static`: scripts carry the application's logic and are
//! what a tester reads.
//!
//! # Cost and determinism
//!
//! The classifier runs once or twice per captured flow on the store's writer
//! thread, so it allocates nothing on the common path: the bundled hosts are a
//! hash map built once, and a lookup is one probe per label of the host
//! (a handful). It reads no clock, no file and no environment: the same input
//! and rules always give the same class.
//!
//! # Where it runs
//!
//! The store's writer calls a [`NoiseSource`] as it records a flow's heads
//! (`teapot_store::writer::noise`), and stores the class in `flows.noise`, so
//! `flows list 'noise:...'` is an indexed filter, works with no engine
//! running, and gives the same answer after a restart. The engine's source
//! adds the scope in force; a source that knows no scope is [`NoiseRules`]
//! itself.
//!
//! The user's additions come from `config.toml` `[noise]`
//! (`teapot_store::config::noise`).
//!
//! Owner: bn-272e (this directory).

pub mod bundled;

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;
use std::sync::LazyLock;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::filter::glob::Glob;

/// The noise class of a flow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NoiseClass {
    /// Not noise.
    #[default]
    None,
    /// An image, font, stylesheet or media file.
    Static,
    /// An analytics, advertising or error-reporting beacon.
    Telemetry,
    /// The browser's own background service.
    Browser,
}

impl NoiseClass {
    /// Every class, `none` first.
    pub const ALL: &'static [Self] = &[Self::None, Self::Static, Self::Telemetry, Self::Browser];

    /// The name used in JSON, the store column and `noise:` filter terms.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Static => "static",
            Self::Telemetry => "telemetry",
            Self::Browser => "browser",
        }
    }

    /// True for every class but `none`.
    #[must_use]
    pub const fn is_noise(self) -> bool {
        !matches!(self, Self::None)
    }
}

impl fmt::Display for NoiseClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A name that is not a noise class.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown noise class {0:?} (none, static, telemetry or browser)")]
pub struct UnknownClass(pub String);

impl FromStr for NoiseClass {
    type Err = UnknownClass;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|c| c.as_str() == text)
            .ok_or_else(|| UnknownClass(crate::redact::cut_for_message(text, 32)))
    }
}

impl Serialize for NoiseClass {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for NoiseClass {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for NoiseClass {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("NoiseClass")
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let names: Vec<&str> = Self::ALL.iter().map(|c| c.as_str()).collect();
        let mut map = serde_json::Map::new();
        map.insert("type".to_owned(), "string".into());
        map.insert("enum".to_owned(), serde_json::Value::from(names));
        schemars::Schema::from(map)
    }
}

/// What the classifier looks at. All text is as recorded: the path has no
/// query.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoiseInput<'a> {
    /// The request method (`None` when unknown).
    pub method: Option<&'a str>,
    /// The destination host, without a port (`None` when unknown).
    pub host: Option<&'a str>,
    /// The path without its query (`None` for `CONNECT` and an unreadable
    /// target).
    pub path: Option<&'a str>,
    /// The response's media type, lower case, without parameters (`None`
    /// before a response, or when it names none).
    pub content_type: Option<&'a str>,
    /// The destination is a host the scope covers.
    pub in_scope: bool,
}

impl<'a> NoiseInput<'a> {
    /// What the classifier looks at in a flow held in memory (the rules and
    /// intercept stages classify a flow that is not stored yet): the
    /// destination host, the request line of the request as received and the
    /// response's `Content-Type`. Text that is not UTF-8 is left out. Scope is
    /// not known here: set `in_scope`, or classify through a [`NoiseSource`]
    /// that knows it.
    #[must_use]
    pub fn from_flow(flow: &'a crate::flow::Flow) -> Self {
        let line = flow.request.line.as_ref();
        Self {
            method: line.and_then(|l| std::str::from_utf8(l.method.as_bytes()).ok()),
            host: flow.destination.as_ref().map(|d| d.host.as_str()),
            path: line
                .and_then(|l| std::str::from_utf8(l.target.as_bytes()).ok())
                .and_then(path_of_target),
            content_type: flow
                .response
                .as_ref()
                .and_then(|r| r.headers.get(b"content-type"))
                .and_then(|v| std::str::from_utf8(v).ok()),
            in_scope: false,
        }
    }
}

/// The path of a request target, without query or fragment: origin form
/// (`/a?b`) and absolute form (`http://h/a?b`). `None` for authority form
/// (`CONNECT`) and anything else.
#[must_use]
pub fn path_of_target(target: &str) -> Option<&str> {
    let rest = match target.split_once("://") {
        Some((scheme, rest))
            if !scheme.is_empty()
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) =>
        {
            &rest[rest.find(['/', '?', '#']).unwrap_or(rest.len())..]
        }
        _ if target.starts_with('/') => target,
        _ if target == "*" => return Some("*"),
        _ => return None,
    };
    rest.split(['?', '#']).next()
}

/// Something that classifies flows as the store's writer records them.
///
/// The writer calls it on its own thread for each flow, so an implementation
/// must be cheap and must not block. [`NoiseRules`] is one (it knows no scope,
/// so it reads `input.in_scope`); the engine's wraps it with the scope in
/// force.
pub trait NoiseSource: Send + Sync + fmt::Debug {
    /// The class of the flow described by `input`.
    fn classify(&self, input: &NoiseInput<'_>) -> NoiseClass;
}

/// A host pattern of the user's: a host and its subdomains (`example.com`),
/// or only the subdomains (`*.example.com`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct HostMatch {
    name: String,
    subdomains_only: bool,
}

impl HostMatch {
    fn parse(text: &str) -> Result<Self, NoiseError> {
        let bad = |why: &'static str| NoiseError::BadHost {
            host: crate::redact::cut_for_message(text, 64),
            why,
        };
        let lower = text.trim().to_ascii_lowercase();
        let (name, subdomains_only) = lower
            .strip_prefix("*.")
            .map_or((lower.as_str(), false), |rest| (rest, true));
        let name = name.strip_suffix('.').unwrap_or(name);
        if name.is_empty() {
            return Err(bad("is empty"));
        }
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(bad(
                "may hold only letters, digits, `.`, `-` and `_` (and a leading `*.`)",
            ));
        }
        if name.starts_with('.') || name.contains("..") {
            return Err(bad("has an empty label"));
        }
        Ok(Self {
            name: name.to_owned(),
            subdomains_only,
        })
    }

    /// `host` is canonical lower case without a trailing dot.
    fn matches(&self, host: &str) -> bool {
        match host.strip_suffix(self.name.as_str()) {
            Some("") => !self.subdomains_only,
            Some(rest) => rest.ends_with('.'),
            None => false,
        }
    }
}

/// One `noise.extra` entry, compiled.
#[derive(Debug, Clone)]
struct ExtraRule {
    host: Option<HostMatch>,
    path: Option<Glob>,
    class: NoiseClass,
}

/// One `noise.extra` entry as written in `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraSpec {
    /// A host (`example.com`: it and its subdomains; `*.example.com`: its
    /// subdomains only). At least one of `host` and `path` is needed.
    pub host: Option<String>,
    /// A path glob over the path without its query (`*` is the only
    /// wildcard).
    pub path: Option<String>,
    /// The class to give: not `none` (use `never` for that).
    pub class: NoiseClass,
}

/// Why a `[noise]` entry cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NoiseError {
    /// A host pattern that is not one.
    #[error("noise host {host:?} {why}")]
    BadHost {
        /// The text, cut to 64 characters.
        host: String,
        /// What is wrong.
        why: &'static str,
    },
    /// An `extra` entry with neither host nor path.
    #[error("a noise.extra entry needs a `host` or a `path`")]
    EmptyExtra,
    /// A path glob that does not start with `/` or `*`.
    #[error("noise path {0:?} must start with `/` or `*`")]
    BadPath(String),
    /// An `extra` entry with class `none`.
    #[error(
        "noise.extra class must be static, telemetry or browser; list hosts that are never noise in `never`"
    )]
    NoneClass,
}

/// The bundled list, compiled once.
struct Bundled {
    hosts: HashMap<&'static str, Vec<(Vec<Glob>, NoiseClass)>>,
    paths: Vec<(Glob, NoiseClass)>,
}

static BUNDLED: LazyLock<Bundled> = LazyLock::new(|| {
    let mut hosts: HashMap<&'static str, Vec<(Vec<Glob>, NoiseClass)>> = HashMap::new();
    for entry in bundled::HOSTS {
        hosts.entry(entry.host).or_default().push((
            entry.paths.iter().map(|p| Glob::new(p, false)).collect(),
            entry.class,
        ));
    }
    let paths = bundled::PATHS
        .iter()
        .map(|(p, class)| (Glob::new(p, false), *class))
        .collect();
    Bundled { hosts, paths }
});

/// The bundled list plus the user's additions and exceptions.
///
/// `NoiseRules::default()` is the bundled list alone.
#[derive(Debug, Clone, Default)]
pub struct NoiseRules {
    extra: Vec<ExtraRule>,
    never: Vec<HostMatch>,
}

impl NoiseRules {
    /// The bundled list with the user's `extra` entries and `never` hosts.
    ///
    /// # Errors
    ///
    /// [`NoiseError`] for an entry that is empty, has a bad host or path, or
    /// gives class `none`.
    pub fn new(extra: &[ExtraSpec], never: &[String]) -> Result<Self, NoiseError> {
        let mut rules = Vec::with_capacity(extra.len());
        for spec in extra {
            if spec.class == NoiseClass::None {
                return Err(NoiseError::NoneClass);
            }
            if spec.host.is_none() && spec.path.is_none() {
                return Err(NoiseError::EmptyExtra);
            }
            let path = match &spec.path {
                Some(p) if p.starts_with('/') || p.starts_with('*') => Some(Glob::new(p, false)),
                Some(p) => return Err(NoiseError::BadPath(crate::redact::cut_for_message(p, 64))),
                None => None,
            };
            rules.push(ExtraRule {
                host: spec.host.as_deref().map(HostMatch::parse).transpose()?,
                path,
                class: spec.class,
            });
        }
        let never = never
            .iter()
            .map(|h| HostMatch::parse(h))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            extra: rules,
            never,
        })
    }

    /// The class of the flow described by `input` (module docs: the rules, in
    /// order).
    #[must_use]
    pub fn classify(&self, input: &NoiseInput<'_>) -> NoiseClass {
        let host = input.host.map(canonical_host);
        let host = host.as_deref();
        if let Some(host) = host
            && self.never.iter().any(|m| m.matches(host))
        {
            return NoiseClass::None;
        }
        if is_static(input) {
            return NoiseClass::Static;
        }
        for rule in &self.extra {
            if rule.matches(host, input.path) {
                return rule.class;
            }
        }
        if input.in_scope {
            return NoiseClass::None;
        }
        bundled_class(host, input.path)
    }
}

impl NoiseSource for NoiseRules {
    fn classify(&self, input: &NoiseInput<'_>) -> NoiseClass {
        Self::classify(self, input)
    }
}

impl ExtraRule {
    fn matches(&self, host: Option<&str>, path: Option<&str>) -> bool {
        if let Some(want) = &self.host
            && !host.is_some_and(|h| want.matches(h))
        {
            return false;
        }
        if let Some(glob) = &self.path
            && !path.is_some_and(|p| glob.matches(p))
        {
            return false;
        }
        true
    }
}

/// `host` lower-cased, without a trailing dot or a port or brackets.
fn canonical_host(host: &str) -> std::borrow::Cow<'_, str> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.bytes().any(|b| b.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(host.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(host)
    }
}

/// Every parent domain of `host`, the host first (`a.b.c`, `b.c`, `c`).
fn suffixes(host: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(host), |h| h.split_once('.').map(|(_, rest)| rest))
}

fn bundled_class(host: Option<&str>, path: Option<&str>) -> NoiseClass {
    if let Some(host) = host {
        for suffix in suffixes(host) {
            let Some(entries) = BUNDLED.hosts.get(suffix) else {
                continue;
            };
            for (paths, class) in entries {
                if paths.is_empty() || path.is_some_and(|p| paths.iter().any(|g| g.matches(p))) {
                    return *class;
                }
            }
        }
    }
    if let Some(path) = path {
        for (glob, class) in &BUNDLED.paths {
            if glob.matches(path) {
                return *class;
            }
        }
    }
    NoiseClass::None
}

/// Rule 2: a static asset.
fn is_static(input: &NoiseInput<'_>) -> bool {
    if let Some(method) = input.method
        && !method.eq_ignore_ascii_case("GET")
        && !method.eq_ignore_ascii_case("HEAD")
    {
        return false;
    }
    match input.content_type {
        Some(ct) if !ct.is_empty() => static_type(ct),
        _ => input.path.is_some_and(static_extension),
    }
}

fn static_type(content_type: &str) -> bool {
    let media = content_type.split(';').next().unwrap_or("").trim();
    let starts = |prefix: &str| {
        media
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    };
    bundled::STATIC_TYPE_PREFIXES.iter().any(|p| starts(p))
        || bundled::STATIC_TYPES
            .iter()
            .any(|t| media.eq_ignore_ascii_case(t))
}

fn static_extension(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or("");
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    bundled::STATIC_EXTENSIONS
        .iter()
        .any(|e| ext.eq_ignore_ascii_case(e))
}

#[cfg(test)]
mod tests;
