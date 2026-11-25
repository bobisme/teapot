//! The `Resolve` trait: a name to candidate addresses.
//!
//! This is the seam behind "connect to the address that was checked" (plan
//! 9.5). The connector resolves a name here, hands every candidate address to
//! the pass gate, and dials one checked `SocketAddr` through `Dial`. It never
//! hands a name to a library that resolves for itself, so a name whose answer
//! changes between two lookups (DNS rebinding) cannot move a connection to an
//! address the gate did not see. A test substitutes the answers: the scripted
//! resolver in teapot-lab.
//!
//! The production implementation is `system_resolver.rs` (bn-3as). The pinned
//! names of `teapot hosts add` are a [`PinTable`]; [`PinnedFirst`] puts them
//! in front of any resolver, so the connector does not repeat that rule.
//! Parsing pins from the project config is `store/config/hosts.rs` (bn-3as).
//!
//! Owner: bn-4nt.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::IpAddr;

use asupersync::Cx;

/// Where an answer came from. A report says "pinned" or "system resolver"
/// without the reader guessing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    /// A name pinned in the project (`teapot hosts add NAME=ADDR`). No lookup
    /// was made.
    Pinned,
    /// The system resolver (glibc, so `/etc/hosts` and, under playpen, the
    /// `--host` entries). In the lab, the scripted resolver stands in for it.
    System,
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pinned => "pinned name",
            Self::System => "system resolver",
        })
    }
}

/// A successful lookup: at least one address, in the order the source gave
/// them. The connector tries them in this order and gates every one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// The name as it was asked (normalised by [`normalize_name`]).
    pub name: String,
    /// Who answered.
    pub source: Source,
    /// Candidate addresses, never empty (see [`Resolved::new`]).
    pub addrs: Vec<IpAddr>,
    /// Whether the resolver proved that `addrs` contains its complete answer.
    /// Ordinary connector selection may use a bounded prefix; callers making
    /// an all-answer security claim must require this to be true.
    pub complete: bool,
}

impl Resolved {
    /// Build an answer. An empty list is not an answer, so it is the typed
    /// error [`ResolveError::NoAddresses`] and callers never index into an
    /// empty list.
    ///
    /// # Errors
    ///
    /// [`ResolveError::NoAddresses`] when `addrs` is empty.
    pub fn new(
        name: impl Into<String>,
        source: Source,
        addrs: Vec<IpAddr>,
    ) -> Result<Self, ResolveError> {
        let name = name.into();
        if addrs.is_empty() {
            return Err(ResolveError::NoAddresses { name });
        }
        Ok(Self {
            name,
            source,
            addrs,
            complete: true,
        })
    }

    /// Marks a bounded answer whose source had at least one additional
    /// distinct address. This stays explicit instead of silently truncating.
    #[must_use]
    pub const fn incomplete(mut self) -> Self {
        self.complete = false;
        self
    }
}

/// Why a lookup gave no address.
#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    /// The name does not exist for this resolver. Under playpen an unpinned
    /// name fails like this (`EAI_NONAME`, "Name or service not known"); the
    /// message to the operator is "pin it: teapot hosts add NAME=ADDR", and it
    /// is never reported as "target down".
    #[error("no such name: {name}")]
    NoSuchName {
        /// The name that was asked.
        name: String,
    },
    /// The name exists but has no address of a usable kind.
    #[error("name has no addresses: {name}")]
    NoAddresses {
        /// The name that was asked.
        name: String,
    },
    /// The lookup was cancelled (the connection or job was stopped).
    #[error("lookup cancelled: {name}")]
    Cancelled {
        /// The name that was asked.
        name: String,
    },
    /// Any other failure (resolver unreachable, timeout, malformed answer).
    #[error("lookup failed for {name}: {source}")]
    Failed {
        /// The name that was asked.
        name: String,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
}

impl ResolveError {
    /// True for [`ResolveError::NoSuchName`], the one failure the connector
    /// reports as an unknown name and not as an upstream fault.
    #[must_use]
    pub const fn is_no_such_name(&self) -> bool {
        matches!(self, Self::NoSuchName { .. })
    }

    /// Classify an `io::Error` from a system lookup. glibc's `EAI_NONAME`
    /// reaches Rust as `ErrorKind::Uncategorized` with the text "Name or
    /// service not known" (or "No address associated with hostname" for
    /// `EAI_NODATA`); `NotFound` is accepted too, for resolvers that map it.
    /// Matching on the text is the only way on stable Rust, so this lives in
    /// one place and `system_resolver.rs` (bn-3as) calls it.
    #[must_use]
    pub fn from_io(name: &str, error: io::Error) -> Self {
        let text = error.to_string();
        if error.kind() == io::ErrorKind::NotFound
            || text.contains("Name or service not known")
            || text.contains("No address associated with hostname")
        {
            Self::NoSuchName {
                name: name.to_owned(),
            }
        } else {
            Self::Failed {
                name: name.to_owned(),
                source: error,
            }
        }
    }
}

/// Resolve a name to candidate addresses.
///
/// The futures are `Send` and take the task's [`Cx`], as asupersync APIs do:
/// the lab's virtual clock and cancellation reach the resolver through it. An
/// implementation must not call `asupersync::net::lookup_one`, `lookup_all` or
/// `spawn_blocking` on a path a lab test can reach (real threads, real
/// lookups). It must not cache: the connector asks per connection and the gate
/// checks what it is given.
pub trait Resolve: Send + Sync {
    /// Look `name` up. A literal IP address is the connector's business, not
    /// asked here.
    fn resolve<'a>(
        &'a self,
        cx: &'a Cx,
        name: &'a str,
    ) -> impl Future<Output = Result<Resolved, ResolveError>> + Send + 'a;
}

/// Lower-case a name and strip one trailing dot, so pins and queries compare
/// equal (hallpass does the same for its `names`).
#[must_use]
pub fn normalize_name(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

/// The pinned names of a project: name to addresses, in the order pinned.
/// Filled by the hosts config (bn-3as).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PinTable {
    pins: BTreeMap<String, Vec<IpAddr>>,
}

impl PinTable {
    /// An empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pin `name` to `addrs`, replacing an earlier pin of the same name. An
    /// empty list removes the pin.
    pub fn pin(&mut self, name: &str, addrs: Vec<IpAddr>) {
        let key = normalize_name(name);
        if addrs.is_empty() {
            self.pins.remove(&key);
        } else {
            self.pins.insert(key, addrs);
        }
    }

    /// The addresses pinned for `name`, if any.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&[IpAddr]> {
        self.pins.get(&normalize_name(name)).map(Vec::as_slice)
    }
}

impl FromIterator<(String, Vec<IpAddr>)> for PinTable {
    fn from_iter<I: IntoIterator<Item = (String, Vec<IpAddr>)>>(iter: I) -> Self {
        let mut table = Self::new();
        for (name, addrs) in iter {
            table.pin(&name, addrs);
        }
        table
    }
}

/// Pinned names first, then `fallback`.
///
/// A pinned name is answered from the table and `fallback` is not asked, not
/// even when it would disagree: the operator's pin decides what a name means
/// (plan 9.5, "Pinned names").
#[derive(Debug, Clone)]
pub struct PinnedFirst<R> {
    pins: PinTable,
    fallback: R,
}

impl<R> PinnedFirst<R> {
    /// Put `pins` in front of `fallback`.
    #[must_use]
    pub const fn new(pins: PinTable, fallback: R) -> Self {
        Self { pins, fallback }
    }

    /// The pins in force.
    #[must_use]
    pub const fn pins(&self) -> &PinTable {
        &self.pins
    }
}

impl<R: Resolve> Resolve for PinnedFirst<R> {
    async fn resolve(&self, cx: &Cx, name: &str) -> Result<Resolved, ResolveError> {
        match self.pins.get(name) {
            Some(addrs) => Resolved::new(normalize_name(name), Source::Pinned, addrs.to_vec()),
            None => self.fallback.resolve(cx, name).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("test address")
    }

    #[test]
    fn names_are_normalised() {
        assert_eq!(normalize_name("App.Example.TEST."), "app.example.test");
    }

    #[test]
    fn an_empty_answer_is_a_typed_error() {
        let err = Resolved::new("a.test", Source::System, Vec::new()).expect_err("empty");
        assert!(matches!(err, ResolveError::NoAddresses { .. }));
    }

    #[test]
    fn pins_compare_case_and_dot_insensitively_and_empty_unpins() {
        let mut pins = PinTable::new();
        pins.pin("Web.Test.", vec![ip("192.0.2.10")]);
        assert_eq!(pins.get("web.test"), Some(&[ip("192.0.2.10")][..]));
        pins.pin("web.test", Vec::new());
        assert_eq!(pins.get("web.test"), None);
    }

    #[test]
    fn eai_noname_text_is_no_such_name() {
        let eai =
            io::Error::other("failed to lookup address information: Name or service not known");
        assert!(ResolveError::from_io("x.test", eai).is_no_such_name());
        let other = io::Error::new(io::ErrorKind::TimedOut, "timed out");
        assert!(!ResolveError::from_io("x.test", other).is_no_such_name());
    }
}
