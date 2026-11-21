//! Scope (plan 3.2, 4, 9.5): the operator's statement of what is interesting
//! and, for originated traffic, of what teapot may touch.
//!
//! A [`Scope`] is a list of [`ScopeEntry`] (host pattern, optional scheme and
//! port, path glob; [`entry`]). [`Scope::check`] answers "is this request in
//! scope" from every canonical wire name of the request (bn-2mk), the name
//! teapot connects to, the ports, the scheme and the path ([`matcher`]).
//! Empty scope matches nothing. The filter term `in:scope` reads a scope
//! snapshot passed in ([`crate::filter::eval::ScopedContext`]).
//!
//! This is a security boundary: for a pass destination that lists no names,
//! the scope match is the name rule for originated traffic (9.5), so a match
//! that should not happen sends attack traffic to a third party. Every doubt
//! is "out of scope".
//!
//! # Example
//!
//! ```
//! use teapot_core::names::canonical::canonicalize_authority;
//! use teapot_core::scope::{Scope, ScopeEntry};
//!
//! let mut scope = Scope::default();
//! let entry = ScopeEntry::parse("example.com")?.with_subdomains()?;
//! assert!(scope.add(entry)?);
//! let host = canonicalize_authority(b"API.Example.com.:443")?;
//! assert!(scope.covers_host(&host));
//! let other = canonicalize_authority(b"badexample.com")?;
//! assert!(!scope.covers_host(&other));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! Owner: bn-1dh.

pub mod entry;
pub mod matcher;
// bn-1wd5 (M3, notes/m3-layout.md): the scope suggestion.
pub mod suggest;

use serde::{Deserialize, Serialize};

pub use entry::{EntryError, HostPattern, PathPattern, ScopeEntry};
pub use matcher::{OutOfScope, Reason, ScopeSource};

use crate::names::canonical::WireHost;

/// Most entries in one scope. A hand-kept scope is a few dozen entries; the
/// bound keeps a hostile `config.toml` from making every send walk a huge
/// list.
pub const MAX_ENTRIES: usize = 4096;

/// A scope could not be built or changed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ScopeError {
    /// Over [`MAX_ENTRIES`].
    #[error("scope holds at most {MAX_ENTRIES} entries")]
    TooMany,
    /// The same entry twice in a list that is read whole (`config.toml`).
    #[error("scope entry `{0}` is listed twice")]
    Duplicate(String),
}

/// The scope: a set of entries, in the order they were added.
///
/// Its serde form is the list of entries (`[[scope]]` in `config.toml`, a
/// JSON array), each in [`ScopeEntry`]'s strict form; a list with a
/// duplicate or over [`MAX_ENTRIES`] is refused.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Scope {
    entries: Vec<ScopeEntry>,
}

impl Scope {
    /// A scope of `entries`.
    ///
    /// # Errors
    ///
    /// [`ScopeError::TooMany`] or [`ScopeError::Duplicate`].
    pub fn from_entries(entries: Vec<ScopeEntry>) -> Result<Self, ScopeError> {
        if entries.len() > MAX_ENTRIES {
            return Err(ScopeError::TooMany);
        }
        let mut seen = std::collections::HashSet::with_capacity(entries.len());
        for entry in &entries {
            if !seen.insert(entry) {
                return Err(ScopeError::Duplicate(entry.to_string()));
            }
        }
        Ok(Self { entries })
    }

    /// The entries, in order.
    #[must_use]
    pub fn entries(&self) -> &[ScopeEntry] {
        &self.entries
    }

    /// True when there are no entries: nothing is in scope.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Adds `entry`. Returns false, changing nothing, when it is already
    /// there (adding is idempotent, plan 7.2).
    ///
    /// # Errors
    ///
    /// [`ScopeError::TooMany`] when the scope is full.
    pub fn add(&mut self, entry: ScopeEntry) -> Result<bool, ScopeError> {
        if self.entries.contains(&entry) {
            return Ok(false);
        }
        if self.entries.len() >= MAX_ENTRIES {
            return Err(ScopeError::TooMany);
        }
        self.entries.push(entry);
        Ok(true)
    }

    /// Removes `entry`. Returns false when it was not there.
    pub fn remove(&mut self, entry: &ScopeEntry) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e != entry);
        self.entries.len() != before
    }

    /// Removes every entry.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// True when some entry's host pattern covers `host`, whatever its
    /// scheme, port and path. For a question about a host alone, such as
    /// `rules add` refusing a `host:` term no entry covers (bn-2us). A
    /// request needs [`Scope::check`].
    #[must_use]
    pub fn covers_host(&self, host: &WireHost) -> bool {
        self.entries.iter().any(|e| e.host().matches(host))
    }
}

impl<'de> Deserialize<'de> for Scope {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let entries = Vec::<ScopeEntry>::deserialize(deserializer)?;
        Self::from_entries(entries).map_err(serde::de::Error::custom)
    }
}

impl schemars::JsonSchema for Scope {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("Scope")
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        <Vec<ScopeEntry>>::json_schema(generator)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(text: &str) -> ScopeEntry {
        ScopeEntry::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    #[test]
    fn add_is_idempotent_and_remove_says_what_it_did() {
        let mut scope = Scope::default();
        assert!(scope.is_empty());
        assert_eq!(scope.add(entry("example.com")), Ok(true));
        // Another spelling of the same entry is the same entry.
        assert_eq!(scope.add(entry("EXAMPLE.com.")), Ok(false));
        assert_eq!(scope.entries().len(), 1);
        assert_eq!(scope.add(entry("https://example.com")), Ok(true));
        assert!(scope.remove(&entry("example.com")));
        assert!(!scope.remove(&entry("example.com")));
        assert_eq!(scope.entries(), &[entry("https://example.com")]);
        scope.clear();
        assert!(scope.is_empty());
    }

    #[test]
    fn serde_list_refuses_duplicates_and_too_many() {
        let json = r#"[{"host": "example.com"}, {"host": "example.com", "path": "/*"}]"#;
        let err = serde_json::from_str::<Scope>(json).expect_err("duplicate");
        assert!(err.to_string().contains("listed twice"), "{err}");
        let many: Vec<ScopeEntry> = (0..=MAX_ENTRIES)
            .map(|i| entry(&format!("h{i}.example")))
            .collect();
        assert_eq!(Scope::from_entries(many), Err(ScopeError::TooMany));
        let ok: Scope = serde_json::from_str(r#"[{"host": "a.example"}, {"host": "*.b.example"}]"#)
            .expect("scope");
        assert_eq!(ok.entries().len(), 2);
        assert_eq!(
            serde_json::to_value(&ok).expect("json"),
            serde_json::json!([
                {"host": "a.example", "subdomains": false, "path": "/*"},
                {"host": "*.b.example", "subdomains": false, "path": "/*"},
            ])
        );
    }

    #[test]
    fn a_full_scope_refuses_more() {
        let mut scope = Scope::default();
        for i in 0..MAX_ENTRIES {
            assert_eq!(scope.add(entry(&format!("h{i}.example"))), Ok(true));
        }
        assert_eq!(
            scope.add(entry("one-more.example")),
            Err(ScopeError::TooMany)
        );
        // An entry already there is still a no-op, not an error.
        assert_eq!(scope.add(entry("h0.example")), Ok(false));
    }
}
