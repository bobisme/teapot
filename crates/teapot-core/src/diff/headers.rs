//! Start line, status and headers compared by name (multiset,
//! case-insensitive): added, removed, changed, and order changes when asked.
//!
//! # Rules
//!
//! Headers are grouped by lower-cased name. Per name, the values of the two
//! sides are compared as multisets (exact bytes; a duplicate counts):
//!
//! - values only in `a` and none only in `b`: each is `removed`;
//! - values only in `b` and none only in `a`: each is `added`;
//! - both: one `changed` entry with the values that left and the values that
//!   arrived (values present on both sides are not listed).
//!
//! Order is a separate question, asked with `order == true`: take the headers
//! each side has in common (up to the smaller count per name) and compare the
//! sequence of their names. `order_changed` is `None` when not asked.
//!
//! Cost: O(n log n) in the number of header lines; memory O(n).
//!
//! Owner: bn-xdq.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::Serialize;

use crate::flow::{Headers, WireBytes};

/// One header line that exists on one side only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct HeaderLine {
    /// Name, in the casing it first appeared in.
    pub name: WireBytes,
    /// Value.
    pub value: WireBytes,
}

/// A header present on both sides whose values differ.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct HeaderChange {
    /// Name, in the casing of side `a` (or `b` when only `b` has it).
    pub name: WireBytes,
    /// Values only side `a` has, sorted.
    pub before: Vec<WireBytes>,
    /// Values only side `b` has, sorted.
    pub after: Vec<WireBytes>,
}

/// The difference between two header lists.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct HeaderDiff {
    /// Lines only side `b` has.
    pub added: Vec<HeaderLine>,
    /// Lines only side `a` has.
    pub removed: Vec<HeaderLine>,
    /// Names whose values differ.
    pub changed: Vec<HeaderChange>,
    /// Whether the common headers appear in a different order. `None` when
    /// order was not asked about.
    pub order_changed: Option<bool>,
}

impl HeaderDiff {
    /// True when nothing differs (including order, when it was asked).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.changed.is_empty()
            && self.order_changed != Some(true)
    }
}

#[derive(Default)]
struct Group<'a> {
    display_a: Option<&'a [u8]>,
    display_b: Option<&'a [u8]>,
    a: Vec<&'a [u8]>,
    b: Vec<&'a [u8]>,
}

/// Values in `left` not matched by one in `right` (multiset difference); both
/// inputs sorted.
fn minus<'a>(left: &[&'a [u8]], right: &[&'a [u8]]) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    let mut r = 0usize;
    for &value in left {
        while right.get(r).is_some_and(|&x| x < value) {
            r += 1;
        }
        if right.get(r) == Some(&value) {
            r += 1;
        } else {
            out.push(value);
        }
    }
    out
}

/// Compare two header lists. `order` also reports reordering.
#[must_use]
pub fn diff_headers(a: &Headers, b: &Headers, order: bool) -> HeaderDiff {
    let mut groups: BTreeMap<Vec<u8>, Group<'_>> = BTreeMap::new();
    for header in a {
        let group = groups
            .entry(header.name().to_ascii_lowercase())
            .or_default();
        group.display_a.get_or_insert_with(|| header.name());
        group.a.push(header.value());
    }
    for header in b {
        let group = groups
            .entry(header.name().to_ascii_lowercase())
            .or_default();
        group.display_b.get_or_insert_with(|| header.name());
        group.b.push(header.value());
    }
    let mut diff = HeaderDiff::default();
    for group in groups.values_mut() {
        group.a.sort_unstable();
        group.b.sort_unstable();
        let name = WireBytes::from(group.display_a.or(group.display_b).unwrap_or_default());
        let gone = minus(&group.a, &group.b);
        let came = minus(&group.b, &group.a);
        match (gone.is_empty(), came.is_empty()) {
            (true, true) => {}
            (false, true) => diff.removed.extend(gone.iter().map(|v| HeaderLine {
                name: name.clone(),
                value: WireBytes::from(*v),
            })),
            (true, false) => diff.added.extend(came.iter().map(|v| HeaderLine {
                name: name.clone(),
                value: WireBytes::from(*v),
            })),
            (false, false) => diff.changed.push(HeaderChange {
                name,
                before: gone.iter().map(|v| WireBytes::from(*v)).collect(),
                after: came.iter().map(|v| WireBytes::from(*v)).collect(),
            }),
        }
    }
    if order {
        diff.order_changed = Some(common_order(a, &groups) != common_order(b, &groups));
    }
    diff
}

/// The names of `own`'s headers that the other side also has (up to the smaller
/// count per name), in `own`'s order, lower-cased.
fn common_order(own: &Headers, groups: &BTreeMap<Vec<u8>, Group<'_>>) -> Vec<Vec<u8>> {
    let mut taken: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
    let mut out = Vec::new();
    for header in own {
        let name = header.name().to_ascii_lowercase();
        let Some(group) = groups.get(&name) else {
            continue;
        };
        let limit = group.a.len().min(group.b.len());
        let seen = taken.entry(name.clone()).or_insert(0);
        if *seen < limit {
            *seen += 1;
            out.push(name);
        }
    }
    out
}
