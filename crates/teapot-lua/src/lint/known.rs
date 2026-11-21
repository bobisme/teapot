//! What exists in `t`, from [`crate::api::reference::REFERENCE`]: the one
//! table of fields, so the check cannot drift from what is installed.

use std::collections::{BTreeSet, HashMap};

use teapot_core::filter::error::nearest;

use crate::api::reference::{ApiEntry, Availability};

/// Top-level fields of `t` that exist in M3 but have no row in the
/// reference yet (their bones add the rows later). They are known, and
/// nothing under them is checked, so a script that uses them is never
/// reported as wrong.
// bn-1gbx: `store`, `log` and `scope` have their rows now.
// bn-6keo: so has `command` (its calls are checked in `calls.rs`).
pub const OPAQUE_TOP: &[&str] = &["on", "cmd"];

/// The names of `t`, as a tree.
#[derive(Debug)]
pub struct Known<'a> {
    entries: HashMap<&'a str, &'a ApiEntry>,
    children: HashMap<String, BTreeSet<String>>,
    hook_only_methods: BTreeSet<String>,
}

/// How a chain `t.a.b.c` resolves.
#[derive(Debug)]
pub enum Resolution<'a> {
    /// The chain reaches a documented field (the first one on the way);
    /// `used` segments belong to it.
    Entry(&'a ApiEntry),
    /// A segment is not a field of its parent.
    Unknown {
        /// The full path up to and including the unknown segment.
        path: String,
        /// The path of the parent.
        parent: String,
        /// The nearest field of the parent, when one is close.
        suggestion: Option<String>,
        /// All the parent's fields.
        fields: Vec<String>,
    },
    /// Fine as far as anyone can tell (a namespace itself, an opaque
    /// field, or something below a leaf).
    Fine,
}

impl<'a> Known<'a> {
    /// The tree of `reference`.
    #[must_use]
    pub fn new(reference: &'a [ApiEntry]) -> Self {
        let mut known = Self {
            entries: HashMap::new(),
            children: HashMap::new(),
            hook_only_methods: BTreeSet::new(),
        };
        for entry in reference {
            if entry.availability == Availability::HookOnly
                && let Some((_, method)) = entry.name.rsplit_once(':')
            {
                known.hook_only_methods.insert(method.to_owned());
            }
            let Some(rest) = entry.name.strip_prefix("t.") else {
                continue;
            };
            known.entries.insert(entry.name, entry);
            let mut parent = "t".to_owned();
            for segment in rest.split('.') {
                known
                    .children
                    .entry(parent.clone())
                    .or_default()
                    .insert(segment.to_owned());
                parent = format!("{parent}.{segment}");
            }
        }
        for name in OPAQUE_TOP {
            known
                .children
                .entry("t".to_owned())
                .or_default()
                .insert((*name).to_owned());
        }
        known
    }

    /// The methods (`tag` of `flow:tag`) that work only in hooks.
    #[must_use]
    pub const fn hook_only_methods(&self) -> &BTreeSet<String> {
        &self.hook_only_methods
    }

    /// Resolves the segments after `t` (`["http", "send"]`).
    #[must_use]
    pub fn resolve(&self, segments: &[String]) -> Resolution<'a> {
        let mut parent = "t".to_owned();
        for segment in segments {
            let path = format!("{parent}.{segment}");
            if let Some(entry) = self.entries.get(path.as_str()) {
                return Resolution::Entry(entry);
            }
            let siblings = self.children.get(&parent);
            if siblings.is_some_and(|s| s.contains(segment)) {
                if self.children.contains_key(&path) {
                    parent = path;
                    continue;
                }
                return Resolution::Fine;
            }
            let Some(siblings) = siblings else {
                return Resolution::Fine;
            };
            let suggestion = nearest(segment, siblings.iter().map(String::as_str))
                .map(|n| format!("{parent}.{n}"));
            return Resolution::Unknown {
                path,
                parent,
                suggestion,
                fields: siblings.iter().cloned().collect(),
            };
        }
        Resolution::Fine
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::reference::REFERENCE;

    fn segs(path: &str) -> Vec<String> {
        path.split('.').map(str::to_owned).collect()
    }

    #[test]
    fn resolves_against_the_reference() {
        let known = Known::new(REFERENCE);
        assert!(matches!(
            known.resolve(&segs("http.send")),
            Resolution::Entry(e) if e.name == "t.http.send"
        ));
        match known.resolve(&segs("flwos.list")) {
            Resolution::Unknown { suggestion, .. } => {
                assert_eq!(suggestion.as_deref(), Some("t.flows"));
            }
            other => panic!("{other:?}"),
        }
        match known.resolve(&segs("http.snd")) {
            Resolution::Unknown { suggestion, .. } => {
                assert_eq!(suggestion.as_deref(), Some("t.http.send"));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            known.resolve(&segs("store.get")),
            Resolution::Entry(e) if e.name == "t.store.get"
        ));
        match known.resolve(&segs("store.gte")) {
            Resolution::Unknown { suggestion, .. } => {
                assert_eq!(suggestion.as_deref(), Some("t.store.get"));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(known.resolve(&segs("util")), Resolution::Fine));
        assert!(matches!(
            known.resolve(&segs("check.passive")),
            Resolution::Entry(e) if e.name == "t.check"
        ));
    }
}
