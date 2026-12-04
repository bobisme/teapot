//! A scope entry.
//!
//! An entry is a host pattern, an optional scheme and port, and a path glob
//! (default `/*`). The host pattern is one of the two forms of plan section 4
//! ("the exact origin, with including its subdomains as a separate choice"),
//! plus the `*.` form people type:
//!
//! | Text | Pattern | Matches |
//! |---|---|---|
//! | `example.com` | [`HostPattern::Exact`] | `example.com` only |
//! | `example.com` with subdomains | [`HostPattern::WithSubdomains`] | `example.com`, `a.example.com`, `b.a.example.com` |
//! | `*.example.com` | [`HostPattern::SubdomainsOnly`] | `a.example.com`, not `example.com` |
//! | `192.0.2.1`, `[2001:db8::1]` | [`HostPattern::Exact`] | that address only, never a name |
//! | `https://example.com` | exact host, scheme `https`, port 443 | the exact origin |
//! | `example.com:8443` | exact host, port 8443, any scheme | |
//!
//! No pattern ever matches `badexample.com` for `example.com` or
//! `example.com.evil.test`: a subdomain is a name that ends in `.` and the
//! entry's whole name. Names are compared in canonical form
//! ([`crate::names::canonical`]): ASCII lower case, no trailing dot,
//! internationalized labels as `xn--`. An IPv4-mapped IPv6 address is held as
//! its IPv4 address (the gate unmaps it the same way before it connects).
//!
//! # Two ways in
//!
//! - [`ScopeEntry::parse`] reads what an operator types (`teapot scope add`,
//!   the TUI): any spelling a browser would accept for the host, which it
//!   canonicalizes.
//! - The serde form, for `[[scope]]` in `config.toml` and for JSON output,
//!   is strict: the host must already be in canonical form (as in
//!   `[hosts]` and `ignore-hosts`), and a misspelling is refused with the
//!   spelling to use. teapot writes this form itself, so a hand edit that does
//!   not match it is a mistake worth stopping on.
//!
//! ```toml
//! [[scope]]
//! host = "example.com"
//! subdomains = true
//! path = "/*"
//!
//! [[scope]]
//! host = "app.example.net"
//! subdomains = false
//! scheme = "https"
//! port = 443
//! path = "/api/*"
//! ```
//!
//! `scheme` needs `port` (an origin is scheme, host and port). `subdomains`
//! cannot be set on an address or on a `*.` host. A subdomain pattern needs
//! at least two labels (`*.com` and `com` with subdomains are refused: almost
//! certainly a mistake, and they would cover a whole top-level domain).
//!
//! # The path glob
//!
//! `*` is any run of characters, `/` included (the filter language's glob,
//! [`crate::filter::glob`]); everything else is literal and case-sensitive.
//! The glob starts with `/`. How a request's path is read for it is in
//! [`super::matcher`].
//!
//! No exclusion entries: the plan has none (bn-1dh, "Why this way").

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::filter::glob::Glob;
use crate::flow::Scheme;
use crate::names::canonical::{CanonicalName, NameError, WireHost, canonicalize_authority};

/// The path glob of an entry that does not name one: every path.
pub const DEFAULT_PATH: &str = "/*";

/// Longest path glob, in bytes.
pub const MAX_PATH_LEN: usize = 1024;

/// Longest entry text [`ScopeEntry::parse`] reads, in bytes.
pub const MAX_ENTRY_TEXT: usize = 2048;

/// Why an entry could not be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error", rename_all = "snake_case")]
#[non_exhaustive]
pub enum EntryError {
    /// Nothing where a host belongs.
    #[error("the scope entry is empty")]
    Empty,
    /// Over [`MAX_ENTRY_TEXT`].
    #[error("the scope entry is longer than {MAX_ENTRY_TEXT} bytes")]
    TooLong,
    /// The host is not a host.
    #[error("`{text}` is not a host name or an IP address: {reason}")]
    BadHost {
        /// The host as written.
        text: String,
        /// Why.
        reason: NameError,
    },
    /// A URL with a scheme other than `http` or `https`.
    #[error("`{scheme}` is not a scheme scope knows (http, https)")]
    Scheme {
        /// The scheme as written.
        scheme: String,
    },
    /// A URL with a path, query or fragment.
    #[error("give the path with `--path`, not in the URL")]
    PathInUrl,
    /// A `*` anywhere but a leading `*.` label.
    #[error("`*` is allowed only as the whole first label (`*.example.com`)")]
    Wildcard,
    /// `*.` in front of an IP address.
    #[error("an IP address has no subdomains")]
    SubdomainsOfAddress,
    /// A subdomain pattern on a name of one label.
    #[error(
        "`{name}` is a single label; a subdomain pattern on it would cover a whole top-level domain"
    )]
    SingleLabel {
        /// The name.
        name: String,
    },
    /// `subdomains = true` on a `*.` host.
    #[error("`*.` already means subdomains; drop `subdomains`")]
    SubdomainsTwice,
    /// A port in the `host` field of the serde form.
    #[error("give the port as `port`, not in `host`")]
    PortInHost,
    /// A scheme with no port in the serde form.
    #[error("`scheme` needs `port`: an origin is scheme, host and port")]
    SchemeWithoutPort,
    /// A host in the serde form that is not in canonical form.
    #[error("write `{written}` as `{canonical}`")]
    NotCanonical {
        /// As written.
        written: String,
        /// The spelling to use.
        canonical: String,
    },
    /// A path glob that does not start with `/`, is too long, or holds a
    /// control character, white space, `?` or `#`.
    #[error("the path glob `{path}` {why}")]
    BadPath {
        /// The glob as written (cut to [`MAX_PATH_LEN`]).
        path: String,
        /// What is wrong.
        why: &'static str,
    },
}

/// Which hosts an entry covers. See the module docs.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum HostPattern {
    /// This host and no other: a canonical name, or an IP address (IPv4-mapped
    /// IPv6 held as IPv4).
    Exact(WireHost),
    /// This name and every name under it.
    WithSubdomains(CanonicalName),
    /// Only names under this one (`*.example.com`).
    SubdomainsOnly(CanonicalName),
}

impl HostPattern {
    /// True when `host` is covered. An address matches only an exact entry
    /// for that address (an IPv4-mapped IPv6 address as its IPv4 address);
    /// a name never matches an address entry.
    #[must_use]
    pub fn matches(&self, host: &WireHost) -> bool {
        match (self, host) {
            (Self::Exact(WireHost::Address(want)), WireHost::Address(got)) => {
                *want == got.to_canonical()
            }
            (Self::Exact(WireHost::Name(want)), WireHost::Name(got)) => want == got,
            (Self::WithSubdomains(base), WireHost::Name(got)) => {
                got == base || is_strict_subdomain(got.as_str(), base.as_str())
            }
            (Self::SubdomainsOnly(base), WireHost::Name(got)) => {
                is_strict_subdomain(got.as_str(), base.as_str())
            }
            _ => false,
        }
    }

    /// The host as the serde form writes it: `example.com`, `*.example.com`,
    /// `192.0.2.1`, `2001:db8::1` (no brackets).
    #[must_use]
    pub fn host_text(&self) -> String {
        match self {
            Self::Exact(host) => host_text(host),
            Self::WithSubdomains(name) => name.as_str().to_owned(),
            Self::SubdomainsOnly(name) => format!("*.{name}"),
        }
    }
}

/// `name` is under `base`: longer, ends with `base`, and a `.` comes right
/// before it. Both are canonical, so this is a byte comparison.
fn is_strict_subdomain(name: &str, base: &str) -> bool {
    name.len() > base.len() + 1
        && name.ends_with(base)
        && name.as_bytes()[name.len() - base.len() - 1] == b'.'
}

/// A host as text: the canonical name, or the address without brackets.
#[must_use]
pub fn host_text(host: &WireHost) -> String {
    match host {
        WireHost::Name(name) => name.as_str().to_owned(),
        WireHost::Address(ip) => ip.to_string(),
    }
}

/// A path glob. See the module docs.
#[derive(Debug, Clone)]
pub struct PathPattern {
    text: String,
    glob: Glob,
}

impl PartialEq for PathPattern {
    fn eq(&self, other: &Self) -> bool {
        self.text == other.text
    }
}

impl Eq for PathPattern {}

impl std::hash::Hash for PathPattern {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.text.hash(state);
    }
}

impl Default for PathPattern {
    fn default() -> Self {
        Self {
            text: DEFAULT_PATH.to_owned(),
            glob: Glob::new(DEFAULT_PATH, false),
        }
    }
}

impl PathPattern {
    /// Checks and compiles `text`.
    ///
    /// # Errors
    ///
    /// [`EntryError::BadPath`] for a glob that does not start with `/`, is
    /// over [`MAX_PATH_LEN`], or holds a control character, white space, `?`
    /// or `#` (a path has no query or fragment, so such a glob could never
    /// match).
    pub fn new(text: &str) -> Result<Self, EntryError> {
        let bad = |why| EntryError::BadPath {
            path: crate::redact::cut_for_message(text, MAX_PATH_LEN),
            why,
        };
        if text.len() > MAX_PATH_LEN {
            return Err(bad("is too long"));
        }
        if !text.starts_with('/') {
            return Err(bad("does not start with `/`"));
        }
        if text
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '?' || c == '#')
        {
            return Err(bad("holds a control character, white space, `?` or `#`"));
        }
        Ok(Self {
            text: text.to_owned(),
            glob: Glob::new(text, false),
        })
    }

    /// The glob as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// True for a glob that matches every path (`/*`, `/**`): the only kind
    /// that matches a request with no path (`CONNECT`, `*`, an unreadable
    /// target).
    #[must_use]
    pub fn matches_every_path(&self) -> bool {
        self.text
            .strip_prefix('/')
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b == b'*'))
    }

    /// True when the glob matches `path` (a whole-value match).
    #[must_use]
    pub fn matches(&self, path: &str) -> bool {
        self.glob.matches(path)
    }
}

/// One scope entry. Build with [`ScopeEntry::parse`], [`ScopeEntry::exact`]
/// or the serde form; the fields are private so every entry holds canonical
/// values.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ScopeEntry {
    host: HostPattern,
    scheme: Option<Scheme>,
    port: Option<u16>,
    path: PathPattern,
}

impl ScopeEntry {
    /// An entry for `host` alone, any scheme, port and path: the entry the
    /// fix for an out-of-scope refusal adds (`teapot scope add <host>`).
    #[must_use]
    pub fn exact(host: &WireHost) -> Self {
        let host = match host {
            WireHost::Address(ip) => WireHost::Address(ip.to_canonical()),
            WireHost::Name(name) => WireHost::Name(name.clone()),
        };
        Self {
            host: HostPattern::Exact(host),
            scheme: None,
            port: None,
            path: PathPattern::default(),
        }
    }

    /// An entry for the origin `scheme://host:port`, any path: the narrow
    /// fix for a refusal where some entry covers the host but not this
    /// scheme or port.
    #[must_use]
    pub fn origin(host: &WireHost, scheme: Scheme, port: u16) -> Self {
        Self {
            scheme: Some(scheme),
            port: Some(port),
            ..Self::exact(host)
        }
    }

    /// Reads an entry as an operator types it: `example.com`,
    /// `example.com:8443`, `*.example.com`, `192.0.2.1`, `[2001:db8::1]:443`,
    /// `https://example.com` (scheme, host and the port, default by scheme).
    /// The host may be spelled any way [`canonicalize_authority`] accepts.
    ///
    /// # Errors
    ///
    /// An [`EntryError`] for anything else: user information, a path in a
    /// URL, a scheme other than `http`/`https`, a misplaced `*`, a bad host or
    /// port.
    pub fn parse(text: &str) -> Result<Self, EntryError> {
        if text.is_empty() {
            return Err(EntryError::Empty);
        }
        if text.len() > MAX_ENTRY_TEXT {
            return Err(EntryError::TooLong);
        }
        let (scheme, authority) = match text.find("://") {
            Some(at) => {
                let scheme_text = &text[..at];
                let scheme = if scheme_text.eq_ignore_ascii_case("http") {
                    Scheme::Http
                } else if scheme_text.eq_ignore_ascii_case("https") {
                    Scheme::Https
                } else {
                    return Err(EntryError::Scheme {
                        scheme: scheme_text.to_owned(),
                    });
                };
                let rest = &text[at + 3..];
                let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
                if !matches!(&rest[end..], "" | "/") {
                    return Err(EntryError::PathInUrl);
                }
                (Some(scheme), &rest[..end])
            }
            None => (None, text),
        };
        let (host, port) = parse_host(authority)?;
        let port = match (scheme, port) {
            (Some(Scheme::Https), None) => Some(443),
            (Some(_), None) => Some(80),
            (_, port) => port,
        };
        Ok(Self {
            host,
            scheme,
            port,
            path: PathPattern::default(),
        })
    }

    /// The same entry covering the name's subdomains too (`--subdomains`).
    ///
    /// # Errors
    ///
    /// [`EntryError::SubdomainsOfAddress`] for an address,
    /// [`EntryError::SubdomainsTwice`] for a `*.` entry,
    /// [`EntryError::SingleLabel`] for a name of one label.
    pub fn with_subdomains(self) -> Result<Self, EntryError> {
        let host = match self.host {
            HostPattern::Exact(WireHost::Name(name)) => {
                check_labels(&name)?;
                HostPattern::WithSubdomains(name)
            }
            HostPattern::Exact(WireHost::Address(_)) => {
                return Err(EntryError::SubdomainsOfAddress);
            }
            HostPattern::WithSubdomains(_) => self.host,
            HostPattern::SubdomainsOnly(_) => return Err(EntryError::SubdomainsTwice),
        };
        Ok(Self { host, ..self })
    }

    /// The same entry with path glob `path` (`--path`).
    ///
    /// # Errors
    ///
    /// As [`PathPattern::new`].
    pub fn with_path(self, path: &str) -> Result<Self, EntryError> {
        Ok(Self {
            path: PathPattern::new(path)?,
            ..self
        })
    }

    /// The host pattern.
    #[must_use]
    pub const fn host(&self) -> &HostPattern {
        &self.host
    }

    /// The scheme, when the entry names one (an exact origin).
    #[must_use]
    pub const fn scheme(&self) -> Option<Scheme> {
        self.scheme
    }

    /// The port, when the entry names one.
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }

    /// The path glob.
    #[must_use]
    pub const fn path(&self) -> &PathPattern {
        &self.path
    }

    /// The target as [`ScopeEntry::parse`] reads it back: `example.com`,
    /// `*.example.com`, `https://example.com`, `[2001:db8::1]:8443`. With
    /// [`ScopeEntry::with_subdomains`] and [`ScopeEntry::with_path`] (when
    /// not the default) it rebuilds the entry; [`ScopeEntry::add_command`]
    /// spells those as flags.
    #[must_use]
    pub fn target_text(&self) -> String {
        let host = match &self.host {
            HostPattern::Exact(WireHost::Address(IpAddr::V6(ip)))
                if self.port.is_some() || self.scheme.is_some() =>
            {
                format!("[{ip}]")
            }
            other => other.host_text(),
        };
        match (self.scheme, self.port) {
            (Some(scheme), Some(port)) if Some(port) == default_port(scheme) => {
                format!("{scheme}://{host}")
            }
            (Some(scheme), Some(port)) => format!("{scheme}://{host}:{port}"),
            (_, Some(port)) => format!("{host}:{port}"),
            (_, None) => host,
        }
    }

    /// What `teapot scope add` takes to add this entry: the target text,
    /// whether it is `--subdomains`, and the `--path` when it is not the
    /// default.
    #[must_use]
    pub fn add_parts(&self) -> (String, bool, Option<String>) {
        (
            self.target_text(),
            matches!(self.host, HostPattern::WithSubdomains(_)),
            (self.path.as_str() != DEFAULT_PATH).then(|| self.path.as_str().to_owned()),
        )
    }

    /// The exact command that adds this entry:
    /// `teapot scope add example.com --subdomains --path '/api/*'`. Arguments
    /// that a shell would read specially are single-quoted. (The engine
    /// builds a `CommandLine` from [`add_parts`](Self::add_parts) instead.)
    #[must_use]
    pub fn add_command(&self) -> String {
        // (the parts: `add_parts`)
        let mut out = format!("teapot scope add {}", shell_word(&self.target_text()));
        if matches!(self.host, HostPattern::WithSubdomains(_)) {
            out.push_str(" --subdomains");
        }
        if self.path.as_str() != DEFAULT_PATH {
            out.push_str(" --path ");
            out.push_str(&shell_word(self.path.as_str()));
        }
        out
    }
}

impl fmt::Display for ScopeEntry {
    /// The target text, then ` (with subdomains)` and ` path <glob>` when they
    /// apply.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.target_text())?;
        if matches!(self.host, HostPattern::WithSubdomains(_)) {
            f.write_str(" (with subdomains)")?;
        }
        if self.path.as_str() != DEFAULT_PATH {
            write!(f, " path {}", self.path.as_str())?;
        }
        Ok(())
    }
}

const fn default_port(scheme: Scheme) -> Option<u16> {
    match scheme {
        Scheme::Http => Some(80),
        Scheme::Https => Some(443),
    }
}

/// `word` as one shell word: as is when it holds only characters no shell
/// treats specially, else single-quoted with `'` escaped.
fn shell_word(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-:/@%+=,".contains(&b));
    if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// A subdomain pattern needs a name of at least two labels.
fn check_labels(name: &CanonicalName) -> Result<(), EntryError> {
    if name.as_str().contains('.') {
        Ok(())
    } else {
        Err(EntryError::SingleLabel {
            name: name.as_str().to_owned(),
        })
    }
}

/// Reads `host`, `host:port`, `[v6]`, `[v6]:port` and `*.name[:port]`.
fn parse_host(authority: &str) -> Result<(HostPattern, Option<u16>), EntryError> {
    if authority.is_empty() {
        return Err(EntryError::Empty);
    }
    let bad = |reason| EntryError::BadHost {
        text: authority.to_owned(),
        reason,
    };
    let (wild, rest) = authority
        .strip_prefix("*.")
        .map_or((false, authority), |rest| (true, rest));
    if rest.contains('*') {
        return Err(EntryError::Wildcard);
    }
    let host = canonicalize_authority(rest.as_bytes()).map_err(bad)?;
    let port = explicit_port(rest.as_bytes());
    let pattern = match host {
        WireHost::Name(name) if wild => {
            check_labels(&name)?;
            HostPattern::SubdomainsOnly(name)
        }
        WireHost::Address(_) if wild => return Err(EntryError::SubdomainsOfAddress),
        WireHost::Address(ip) => HostPattern::Exact(WireHost::Address(ip.to_canonical())),
        WireHost::Name(name) => HostPattern::Exact(WireHost::Name(name)),
    };
    Ok((pattern, port))
}

/// The port written in an authority [`canonicalize_authority`] accepted.
///
/// After `]:` for a bracketed address, after the one `:` of `host:port`;
/// `None` when there is none or it is empty. An unbracketed IPv6 address
/// (two or more colons) has no port.
#[must_use]
pub fn explicit_port(authority: &[u8]) -> Option<u16> {
    let digits = if authority.first() == Some(&b'[') {
        let close = authority.iter().position(|&b| b == b']')?;
        authority.get(close + 1..)?.strip_prefix(b":")?
    } else {
        let mut colons = authority.iter().enumerate().filter(|(_, b)| **b == b':');
        let (at, _) = colons.next()?;
        if colons.next().is_some() {
            return None;
        }
        &authority[at + 1..]
    };
    std::str::from_utf8(digits).ok()?.parse().ok()
}

// ---------------------------------------------------------------------------
// The serde form.

/// The serde form of an entry: `[[scope]]` in `config.toml`, and JSON output.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct EntryForm {
    /// The host in canonical form: `example.com`, `*.example.com`,
    /// `192.0.2.1`, `2001:db8::1`.
    host: String,
    /// True to cover the name's subdomains too.
    #[serde(default)]
    subdomains: bool,
    /// `http` or `https`; needs `port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scheme: Option<Scheme>,
    /// The one port covered; absent for any port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    /// Path glob; `/*` for every path.
    #[serde(default = "default_path")]
    path: String,
}

fn default_path() -> String {
    DEFAULT_PATH.to_owned()
}

impl TryFrom<EntryForm> for ScopeEntry {
    type Error = EntryError;

    fn try_from(form: EntryForm) -> Result<Self, EntryError> {
        if form.host.len() > MAX_ENTRY_TEXT {
            return Err(EntryError::TooLong);
        }
        // Brackets are accepted around an IPv6 address; nothing else.
        let unbracketed = form
            .host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .filter(|h| h.contains(':'))
            .unwrap_or(&form.host);
        let (host, port) = parse_host(&form.host)?;
        if port.is_some() || (unbracketed == form.host && explicit_port_like(&form.host)) {
            return Err(EntryError::PortInHost);
        }
        let canonical = host.host_text();
        if unbracketed != canonical {
            return Err(EntryError::NotCanonical {
                written: form.host,
                canonical,
            });
        }
        if form.scheme.is_some() && form.port.is_none() {
            return Err(EntryError::SchemeWithoutPort);
        }
        let entry = Self {
            host,
            scheme: form.scheme,
            port: form.port,
            path: PathPattern::new(&form.path)?,
        };
        if form.subdomains {
            entry.with_subdomains()
        } else {
            Ok(entry)
        }
    }
}

/// `host:` with an empty port, which [`explicit_port`] reads as none.
fn explicit_port_like(host: &str) -> bool {
    host.matches(':').count() == 1
}

impl From<&ScopeEntry> for EntryForm {
    fn from(entry: &ScopeEntry) -> Self {
        Self {
            host: entry.host.host_text(),
            subdomains: matches!(entry.host, HostPattern::WithSubdomains(_)),
            scheme: entry.scheme,
            port: entry.port,
            path: entry.path.text.clone(),
        }
    }
}

impl Serialize for ScopeEntry {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        EntryForm::from(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ScopeEntry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let form = EntryForm::deserialize(deserializer)?;
        Self::try_from(form).map_err(serde::de::Error::custom)
    }
}

impl schemars::JsonSchema for ScopeEntry {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("ScopeEntry")
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        EntryForm::json_schema(generator)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> ScopeEntry {
        ScopeEntry::parse(text).unwrap_or_else(|e| panic!("{text:?}: {e}"))
    }

    fn toml_entry(text: &str) -> Result<ScopeEntry, String> {
        toml_like(text)
    }

    /// The serde form through JSON (teapot-core has no TOML dependency; the
    /// store's section test reads real `config.toml` text).
    fn toml_like(json: &str) -> Result<ScopeEntry, String> {
        serde_json::from_str::<ScopeEntry>(json).map_err(|e| e.to_string())
    }

    #[test]
    fn operator_text_forms() {
        let e = parse("Example.COM.");
        assert_eq!(e.host().host_text(), "example.com");
        assert_eq!((e.scheme(), e.port()), (None, None));
        assert_eq!(e.path().as_str(), "/*");

        let e = parse("https://Example.com");
        assert_eq!((e.scheme(), e.port()), (Some(Scheme::Https), Some(443)));
        assert_eq!(e.target_text(), "https://example.com");
        let e = parse("HTTP://example.com/");
        assert_eq!((e.scheme(), e.port()), (Some(Scheme::Http), Some(80)));
        let e = parse("https://example.com:8443");
        assert_eq!(e.port(), Some(8443));
        assert_eq!(e.target_text(), "https://example.com:8443");

        let e = parse("example.com:8443");
        assert_eq!((e.scheme(), e.port()), (None, Some(8443)));
        assert_eq!(e.target_text(), "example.com:8443");

        let e = parse("*.Example.com");
        assert_eq!(
            e.host(),
            &HostPattern::SubdomainsOnly(parse_name("example.com"))
        );
        assert_eq!(e.target_text(), "*.example.com");

        let e = parse("bücher.example");
        assert_eq!(e.host().host_text(), "xn--bcher-kva.example");

        let e = parse("[2001:DB8::1]:8443");
        assert_eq!(e.target_text(), "[2001:db8::1]:8443");
        assert_eq!(parse("2001:db8::1").target_text(), "2001:db8::1");
        // Mapped IPv6 is held as IPv4; odd IPv4 spellings as the address.
        assert_eq!(parse("[::ffff:192.0.2.1]").target_text(), "192.0.2.1");
        assert_eq!(parse("0x7f.1").target_text(), "127.0.0.1");
    }

    fn parse_name(text: &str) -> CanonicalName {
        match canonicalize_authority(text.as_bytes()) {
            Ok(WireHost::Name(n)) => n,
            other => panic!("{text}: {other:?}"),
        }
    }

    #[test]
    fn operator_text_errors() {
        for (text, want) in [
            ("", EntryError::Empty),
            (
                "ftp://example.com",
                EntryError::Scheme {
                    scheme: "ftp".into(),
                },
            ),
            ("https://example.com/api", EntryError::PathInUrl),
            ("https://example.com?x", EntryError::PathInUrl),
            ("https://example.com#x", EntryError::PathInUrl),
            ("a.*.example.com", EntryError::Wildcard),
            ("*example.com", EntryError::Wildcard),
            ("*", EntryError::Wildcard),
            ("*.*.example.com", EntryError::Wildcard),
            ("*.192.0.2.1", EntryError::SubdomainsOfAddress),
            ("*.com", EntryError::SingleLabel { name: "com".into() }),
            ("https://", EntryError::Empty),
        ] {
            assert_eq!(ScopeEntry::parse(text), Err(want), "{text:?}");
        }
        for text in [
            "user@example.com",
            "https://user@example.com",
            "https://example.com@evil.test",
            "example.com:99999",
            "example.com..",
            "exa mple.com",
            "example%2ecom",
            "[fe80::1%eth0]",
            "https://[::1",
        ] {
            assert!(
                matches!(ScopeEntry::parse(text), Err(EntryError::BadHost { .. })),
                "{text:?}: {:?}",
                ScopeEntry::parse(text)
            );
        }
        assert_eq!(
            ScopeEntry::parse(&"a".repeat(MAX_ENTRY_TEXT + 1)),
            Err(EntryError::TooLong)
        );
    }

    #[test]
    fn subdomains_flag() {
        let e = parse("example.com").with_subdomains();
        assert!(matches!(
            e.as_ref().map(ScopeEntry::host),
            Ok(HostPattern::WithSubdomains(_))
        ));
        assert_eq!(
            parse("192.0.2.1").with_subdomains(),
            Err(EntryError::SubdomainsOfAddress)
        );
        assert_eq!(
            parse("*.example.com").with_subdomains(),
            Err(EntryError::SubdomainsTwice)
        );
        assert_eq!(
            parse("localhost").with_subdomains(),
            Err(EntryError::SingleLabel {
                name: "localhost".into()
            })
        );
    }

    #[test]
    fn path_globs() {
        assert!(PathPattern::new("/api/*").is_ok());
        for bad in ["", "api/*", "/a b", "/a?b", "/a#b", "/a\nb", "*"] {
            assert!(
                matches!(PathPattern::new(bad), Err(EntryError::BadPath { .. })),
                "{bad:?}"
            );
        }
        assert!(PathPattern::new(&format!("/{}", "a".repeat(MAX_PATH_LEN))).is_err());
        assert!(PathPattern::default().matches_every_path());
        assert!(PathPattern::new("/**").is_ok_and(|p| p.matches_every_path()));
        assert!(PathPattern::new("/").is_ok_and(|p| !p.matches_every_path()));
        assert!(PathPattern::new("/api/*").is_ok_and(|p| !p.matches_every_path()));
    }

    #[test]
    fn add_command_rebuilds_the_entry() {
        let cases = [
            ("example.com", false, None, "teapot scope add example.com"),
            (
                "example.com",
                true,
                Some("/api/*"),
                "teapot scope add example.com --subdomains --path '/api/*'",
            ),
            (
                "*.example.com",
                false,
                None,
                "teapot scope add '*.example.com'",
            ),
            (
                "https://example.com",
                false,
                None,
                "teapot scope add https://example.com",
            ),
            (
                "[2001:db8::1]:8443",
                false,
                None,
                "teapot scope add '[2001:db8::1]:8443'",
            ),
            ("2001:db8::1", false, None, "teapot scope add 2001:db8::1"),
            (
                "example.com",
                false,
                Some("/it's"),
                "teapot scope add example.com --path '/it'\\''s'",
            ),
        ];
        for (text, subs, path, want) in cases {
            let mut e = parse(text);
            if subs {
                e = e.with_subdomains().expect("subdomains");
            }
            if let Some(p) = path {
                e = e.with_path(p).expect("path");
            }
            assert_eq!(e.add_command(), want);
            // The target text parses back to the same host, scheme and port.
            let mut again = parse(&e.target_text());
            if subs {
                again = again.with_subdomains().expect("subdomains");
            }
            if let Some(p) = path {
                again = again.with_path(p).expect("path");
            }
            assert_eq!(again, e, "{text}");
        }
        assert_eq!(
            parse("example.com")
                .with_subdomains()
                .map(|e| e.to_string()),
            Ok("example.com (with subdomains)".to_owned())
        );
    }

    #[test]
    fn serde_form_round_trips() {
        for text in [
            "example.com",
            "*.example.com",
            "https://example.com",
            "http://example.com:8080",
            "example.com:8443",
            "192.0.2.1",
            "[2001:db8::1]",
            "xn--bcher-kva.example",
        ] {
            let e = parse(text).with_path("/x/*").expect("path");
            let json = serde_json::to_string(&e).expect("json");
            assert_eq!(toml_like(&json), Ok(e), "{json}");
        }
        let e = parse("example.com").with_subdomains().expect("subdomains");
        assert_eq!(
            serde_json::to_value(&e).expect("json"),
            serde_json::json!({"host": "example.com", "subdomains": true, "path": "/*"})
        );
        let e = parse("https://example.com");
        assert_eq!(
            serde_json::to_value(&e).expect("json"),
            serde_json::json!({"host": "example.com", "subdomains": false, "scheme": "https", "port": 443, "path": "/*"})
        );
    }

    #[test]
    fn serde_form_is_strict() {
        let ok = toml_entry(r#"{"host": "example.com"}"#);
        assert_eq!(ok, Ok(parse("example.com")));
        assert_eq!(
            toml_entry(r#"{"host": "[2001:db8::1]"}"#),
            Ok(parse("[2001:db8::1]"))
        );
        for (json, needle) in [
            (
                r#"{"host": "Example.com"}"#,
                "write `Example.com` as `example.com`",
            ),
            (r#"{"host": "example.com."}"#, "as `example.com`"),
            (
                r#"{"host": "bücher.example"}"#,
                "as `xn--bcher-kva.example`",
            ),
            (r#"{"host": "::ffff:192.0.2.1"}"#, "as `192.0.2.1`"),
            (r#"{"host": "127.1"}"#, "as `127.0.0.1`"),
            (r#"{"host": "2001:DB8::1"}"#, "as `2001:db8::1`"),
            (r#"{"host": "example.com:443"}"#, "give the port as `port`"),
            (r#"{"host": "example.com:"}"#, "give the port as `port`"),
            (r#"{"host": "[::1]:80"}"#, "give the port as `port`"),
            (
                r#"{"host": "example.com", "scheme": "https"}"#,
                "`scheme` needs `port`",
            ),
            (
                r#"{"host": "*.example.com", "subdomains": true}"#,
                "drop `subdomains`",
            ),
            (
                r#"{"host": "192.0.2.1", "subdomains": true}"#,
                "no subdomains",
            ),
            (
                r#"{"host": "example.com", "path": "api"}"#,
                "does not start with `/`",
            ),
            (r#"{"host": "example.com", "extra": 1}"#, "unknown field"),
            (
                r#"{"host": "example.com", "scheme": "ftp", "port": 21}"#,
                "ftp",
            ),
            (r#"{"host": ""}"#, "empty"),
            (r#"{"host": "a@b.example"}"#, "user information"),
        ] {
            let err = toml_entry(json).expect_err(json);
            assert!(err.contains(needle), "{json}: {err}");
        }
    }

    #[test]
    fn explicit_ports() {
        assert_eq!(explicit_port(b"a.example:8443"), Some(8443));
        assert_eq!(explicit_port(b"a.example:"), None);
        assert_eq!(explicit_port(b"a.example"), None);
        assert_eq!(explicit_port(b"[::1]:80"), Some(80));
        assert_eq!(explicit_port(b"[::1]"), None);
        assert_eq!(explicit_port(b"2001:db8::1"), None);
    }
}
