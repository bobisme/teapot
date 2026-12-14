//! Local `$ref` resolution (module docs of [`super`], "References").
//!
//! Only `#...` references are followed, as JSON pointers into the same
//! document. Anything else is counted and reported as [`Target::External`];
//! nothing here can open a file or a socket. A chain that comes back to a
//! pointer already on it is a cycle, found with a set of the pointers the
//! chain has visited, so each step costs the same however long the chain
//! is. Every step is charged to the document's [`Budget`] before it is
//! taken: one of [`super::Limits::max_ref_follows`], and the pointer's
//! bytes.

use std::cell::Cell;
use std::collections::HashSet;

use serde_json::Value;

use super::DocError;
use super::budget::Budget;
use super::normal::clip;

/// What a value stands for once its references are followed.
#[derive(Debug, Clone, Copy)]
pub(super) enum Target<'a> {
    /// A value of the document.
    Local(&'a Value),
    /// A reference to another document: not followed.
    External,
}

impl<'a> Target<'a> {
    /// The value, when it is one of the document's.
    pub(super) const fn local(self) -> Option<&'a Value> {
        match self {
            Self::Local(value) => Some(value),
            Self::External => None,
        }
    }
}

/// Follows local references in one document.
#[derive(Debug)]
pub(super) struct Resolver<'a> {
    root: &'a Value,
    budget: &'a Budget,
    external: Cell<u64>,
}

impl<'a> Resolver<'a> {
    pub(super) const fn new(root: &'a Value, budget: &'a Budget) -> Self {
        Self {
            root,
            budget,
            external: Cell::new(0),
        }
    }

    /// References to other documents met so far.
    pub(super) const fn external(&self) -> u64 {
        self.external.get()
    }

    /// `value`, or what its `$ref` chain ends at. Every call is a value a
    /// reader looks into: one step of the budget.
    pub(super) fn resolve(&self, value: &'a Value) -> Result<Target<'a>, DocError> {
        self.budget.steps(1)?;
        let mut current = value;
        // The decoded pointers this chain has visited. The error names the
        // reference that comes back, so no ordered chain is kept.
        let mut visited: HashSet<String> = HashSet::new();
        loop {
            let Some(reference) = current.get("$ref").and_then(Value::as_str) else {
                return Ok(Target::Local(current));
            };
            let Some(fragment) = reference.strip_prefix('#') else {
                self.external.set(self.external.get().saturating_add(1));
                return Ok(Target::External);
            };
            self.budget.reference(fragment.len())?;
            let pointer = percent_decode(fragment);
            if visited.contains(&pointer) {
                return Err(DocError::RefCycle {
                    pointer: clip(reference, 200),
                });
            }
            current = if pointer.is_empty() {
                self.root
            } else if pointer.starts_with('/') {
                self.root
                    .pointer(&pointer)
                    .ok_or_else(|| DocError::RefMissing {
                        pointer: clip(reference, 200),
                    })?
            } else {
                // `#name` (an anchor, not a pointer) names nothing this
                // reader knows.
                return Err(DocError::RefMissing {
                    pointer: clip(reference, 200),
                });
            };
            visited.insert(pointer);
        }
    }

    /// [`Resolver::resolve`], `None` for an external reference.
    pub(super) fn local(&self, value: &'a Value) -> Result<Option<&'a Value>, DocError> {
        self.resolve(value).map(Target::local)
    }
}

/// `%XX` decoded (a URI fragment is percent-encoded); bytes that do not make
/// UTF-8 are replaced.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'%'
            && let (Some(high), Some(low)) = (
                bytes.get(at + 1).and_then(|&b| (b as char).to_digit(16)),
                bytes.get(at + 2).and_then(|&b| (b as char).to_digit(16)),
            )
        {
            #[expect(clippy::cast_possible_truncation, reason = "two hex digits fit a byte")]
            out.push((high * 16 + low) as u8);
            at += 3;
            continue;
        }
        out.push(byte);
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
