//! The minimiser's driver (plan 9.7), sans-io.
//!
//! Two parts, both deterministic and free of I/O:
//!
//! - [`items`] reads one request and lists what can be removed from it, as
//!   [`Item`]s in a fixed order, and [`Items::candidate`] builds the request
//!   with a set of them removed (through the edit language, so a candidate is
//!   exactly what `flows replay --set query-:NAME` would send).
//! - [`Driver`] is delta debugging over item indices: it proposes the next
//!   [`Candidate`] (the items to keep) and takes "same" or "not same" back.
//!   It never sends; the caller judges each candidate however it likes (the
//!   engine sends it and compares the answer with a baseline of the original,
//!   `crate::baseline`).
//!
//! # What is removed, in this order
//!
//! 1. **Headers**, in request order, one item per distinct name (every line
//!    of the name goes together), by lower-case name. Never `Host`,
//!    `Content-Length` and `Transfer-Encoding` (the serializer writes the
//!    framing), never `Cookie` as a whole (its cookies are items of their
//!    own), never a name in [`ItemOptions::fixed_headers`].
//! 2. **Cookies** of the `Cookie` header, by name, in order (only when
//!    [`ItemOptions::cookies`]).
//! 3. **Query parameters**, by decoded name, in order.
//! 4. **Form fields** of a urlencoded body, by decoded name, in order.
//! 5. **JSON members** whose value is a leaf, by path (`$.order.note`), in the
//!    order `crate::points` walks the document. A leaf that is an array item
//!    (`$.tags[1]`) is never removed: removing it would move every later item.
//!
//! A name that appears several times is one item and goes as a whole. XML,
//! multipart parts and path segments are never removed; nor is a name the
//! parameter inventory cuts ([`ItemNote::LongName`]). At most
//! [`MAX_ITEMS`] items (the edit language's own bound on one edit list); the
//! rest are kept and listed in [`Items::fixed`] with [`ItemNote::Cut`].
//!
//! # The search
//!
//! Halves first, then smaller chunks, then single items: the driver keeps a
//! list of the items still in the request and a chunk size, starting at half
//! the items (rounded up). It proposes the request without the next chunk of
//! that size; "same" removes the chunk for good (and the next chunk is taken
//! from the same place), "not same" keeps it and moves on. When a pass over
//! the list ends, the chunk size halves (rounded up). At chunk size 1 a pass
//! that removed something is repeated; a pass of single items that removes
//! nothing ends the run: the result is **1-minimal**, removing any one more
//! item was judged "not same" against exactly the request that is left.
//!
//! # Bounds
//!
//! The caller names a ceiling of judgements ([`Driver::new`]); the driver
//! never proposes more, and a run that reaches it ends with
//! [`End::Ceiling`] and the smallest request found so far (always one that
//! was judged "same", or the original). `flows minimise --max-requests`
//! (default [`DEFAULT_MAX_REQUESTS`]) gives it, less the baseline samples;
//! a scan's reproductions give `[scan] repro-max` (bn-zjj3).
//!
//! When the condition is monotone (a request is "same" exactly when it keeps
//! a fixed set of `k` needed items), the run finds exactly those `k` items in
//! at most [`monotone_bound`] judgements: `2·max(k, 1)·L + k`, where `L` is the
//! number of chunk sizes ([`levels`], about `log2 n`). Each pass after the
//! first sees at most `2k` chunks (every chunk kept by the previous pass held
//! a needed item, and the chunks are at least half as large), and the repeated
//! pass of single items costs `k`. Two needed items among 30 take at most
//! 22 judgements.
//!
//! Owner: bn-ouj1 (M5, notes/m5-layout.md).

use std::collections::BTreeSet;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::edit::{ApplyError, ApplyOptions, Edit, EditList, Edited, Segment};
use crate::flow::Request;
use crate::points::{self, Address, Location, Parts};

/// `flows minimise --max-requests` when not given: every send of a run,
/// baseline samples included.
pub const DEFAULT_MAX_REQUESTS: u64 = 64;

/// Most items one request gives; the rest are kept ([`ItemNote::Cut`]). The
/// edit language's bound on one edit list.
pub const MAX_ITEMS: usize = crate::edit::MAX_EDITS;

/// Longest item name shown, in characters; a longer one is cut and ends in
/// `...` (the removal still names the whole item).
pub const MAX_NAME_SHOWN: usize = 128;

/// Headers never removed: the serializer writes the framing, and `Host`
/// names where the request goes.
pub const NEVER_REMOVED: &[&str] = &["host", "content-length", "transfer-encoding"];

/// What kind of part of a request an item is.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum ItemKind {
    /// A header, every line of one name.
    Header,
    /// A cookie of the `Cookie` header.
    Cookie,
    /// A query parameter.
    Query,
    /// A field of a urlencoded body.
    Form,
    /// A JSON member whose value is a leaf.
    Json,
}

impl ItemKind {
    /// The word in text and JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Cookie => "cookie",
            Self::Query => "query",
            Self::Form => "form",
            Self::Json => "json",
        }
    }
}

impl fmt::Display for ItemKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One removable part of a request, by name: never its value.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct Item {
    /// What it is.
    pub kind: ItemKind,
    /// Its name: the lower-case header name, the cookie or parameter name,
    /// the JSON path (`$.a.b`). Text from the request: escape it for a
    /// terminal. At most [`MAX_NAME_SHOWN`] characters.
    pub name: String,
}

impl fmt::Display for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.kind, self.name)
    }
}

fn shown(name: &str) -> String {
    match name.char_indices().nth(MAX_NAME_SHOWN) {
        Some((end, _)) => format!("{}...", &name[..end]),
        None => name.to_owned(),
    }
}

impl Item {
    fn new(kind: ItemKind, name: &str) -> Self {
        Self {
            kind,
            name: shown(name),
        }
    }
}

/// Why a part of the request was kept without being tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ItemNote {
    /// The caller keeps it ([`ItemOptions`]): a session's credential.
    Kept,
    /// Past [`MAX_ITEMS`].
    Cut,
    /// A name of [`crate::shape::MAX_NAME`] bytes or more: the parameter
    /// inventory cuts it there, so a removal could not name it.
    LongName,
}

/// What the caller keeps out of the search.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ItemOptions {
    /// Lower-case header names never removed (besides [`NEVER_REMOVED`]):
    /// the headers a session puts on every send.
    pub fixed_headers: Vec<String>,
    /// Whether the cookies of the `Cookie` header are items. False when a
    /// session sends its own cookies (the request's are replaced).
    pub cookies: bool,
}

/// The items of one request ([`items`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Items {
    list: Vec<Item>,
    edits: Vec<Edit>,
    /// Parts of the request kept without being tried, and why.
    pub fixed: Vec<(Item, ItemNote)>,
}

impl Items {
    /// The items, in the module doc's order.
    #[must_use]
    pub fn items(&self) -> &[Item] {
        &self.list
    }

    /// How many items there are.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.list.len()
    }

    /// No item can be removed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// The edits that remove the items at `removed` (indices into
    /// [`Items::items`]), body and query first, headers last (a removed
    /// `Content-Type` must not stop a form field's removal).
    #[must_use]
    pub fn removals(&self, removed: &[usize]) -> EditList {
        let mut chosen: Vec<usize> = removed
            .iter()
            .copied()
            .filter(|&i| i < self.edits.len())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        chosen.sort_by_key(|&i| (self.list[i].kind == ItemKind::Header, i));
        let mut list = EditList::new();
        for i in chosen {
            // At most MAX_ITEMS edits, the list's own bound: never refused.
            let _ = list.push(self.edits[i].clone());
        }
        list
    }

    /// `request` (with `body`, its stored bytes, content coding kept) with
    /// the items at `removed` taken out.
    ///
    /// # Errors
    ///
    /// The edit language's error, when a removal cannot be applied (a body
    /// that is not stored whole, a name the request does not hold as read):
    /// the caller counts such a candidate as not the same, without sending
    /// it.
    pub fn candidate(
        &self,
        request: &Request,
        body: Option<&[u8]>,
        removed: &[usize],
    ) -> Result<Edited, ApplyError> {
        self.removals(removed)
            .apply(request, body, &ApplyOptions::default())
    }
}

fn header_items(
    request: &Request,
    options: &ItemOptions,
    out: &mut Vec<(Item, Edit)>,
    fixed: &mut Vec<(Item, ItemNote)>,
) {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for header in &request.headers {
        let name = String::from_utf8_lossy(header.name()).to_ascii_lowercase();
        if !seen.insert(name.clone()) || NEVER_REMOVED.contains(&name.as_str()) || name == "cookie"
        {
            continue;
        }
        if options
            .fixed_headers
            .iter()
            .any(|f| f.eq_ignore_ascii_case(&name))
        {
            fixed.push((Item::new(ItemKind::Header, &name), ItemNote::Kept));
            continue;
        }
        let edit = Edit::Header {
            name: String::from_utf8_lossy(header.name()).into_owned(),
            value: None,
        };
        out.push((Item::new(ItemKind::Header, &name), edit));
    }
}

/// A JSON leaf that is an array item: never removed (module doc).
fn is_array_item(address: &Address) -> bool {
    matches!(
        address,
        Address::Json { path } if matches!(path.segments().last(), Some(Segment::Index(_)))
    )
}

/// The removable items of `request` (module doc, "What is removed").
/// `decoded_body` is its body after content decoding (empty for none).
/// Never panics; bounded by [`crate::points`]' own limits and [`MAX_ITEMS`].
#[must_use]
pub fn items(request: &Request, decoded_body: &[u8], options: &ItemOptions) -> Items {
    let mut found: Vec<(Item, Edit)> = Vec::new();
    let mut fixed: Vec<(Item, ItemNote)> = Vec::new();
    header_items(request, options, &mut found, &mut fixed);
    let extraction = points::extract(
        &Parts::of(request, decoded_body),
        &points::Options {
            headers: Vec::new(),
            session_cookies: Vec::new(),
        },
    );
    let mut by_location: [Vec<(Item, Edit)>; 4] = Default::default();
    let mut seen: BTreeSet<(ItemKind, String)> = BTreeSet::new();
    for point in &extraction.points {
        let (slot, kind, edit) = match (&point.location, &point.address) {
            (Location::Cookie, Address::Name { name, .. }) => {
                if !options.cookies {
                    if seen.insert((ItemKind::Cookie, name.clone())) {
                        fixed.push((Item::new(ItemKind::Cookie, name), ItemNote::Kept));
                    }
                    continue;
                }
                (
                    0,
                    ItemKind::Cookie,
                    Edit::CookieRemove { name: name.clone() },
                )
            }
            (Location::Query, Address::Name { name, .. }) => {
                (1, ItemKind::Query, Edit::QueryRemove { name: name.clone() })
            }
            (Location::Form, Address::Name { name, .. }) => {
                (2, ItemKind::Form, Edit::FormRemove { name: name.clone() })
            }
            (Location::Json, address @ Address::Json { path }) if !is_array_item(address) => {
                (3, ItemKind::Json, Edit::JsonRemove { path: path.clone() })
            }
            _ => continue,
        };
        let name = match &point.address {
            Address::Json { path } => path.rooted().to_string(),
            Address::Name { name, .. } => name.clone(),
            _ => continue,
        };
        if !seen.insert((kind, name.clone())) {
            continue;
        }
        if kind != ItemKind::Json && name.len() >= crate::shape::MAX_NAME {
            fixed.push((Item::new(kind, &name), ItemNote::LongName));
            continue;
        }
        by_location[slot].push((Item::new(kind, &name), edit));
    }
    found.extend(by_location.into_iter().flatten());
    let mut out = Items {
        fixed,
        ..Items::default()
    };
    for (n, (item, edit)) in found.into_iter().enumerate() {
        if n >= MAX_ITEMS {
            out.fixed.push((item, ItemNote::Cut));
        } else {
            out.list.push(item);
            out.edits.push(edit);
        }
    }
    out
}

/// How many chunk sizes a run over `n` items passes through: `ceil(n/2)`,
/// halved (rounded up) down to 1. 0 for no items.
#[must_use]
pub const fn levels(n: usize) -> u64 {
    if n == 0 {
        return 0;
    }
    let mut chunk = n.div_ceil(2);
    let mut count = 1;
    while chunk > 1 {
        chunk = chunk.div_ceil(2);
        count += 1;
    }
    count
}

/// The most judgements a run over `n` items takes when exactly `needed` of
/// them make the request "same" (module doc, "Bounds"): `2·max(k, 1)·L + k`.
#[must_use]
pub const fn monotone_bound(n: usize, needed: usize) -> u64 {
    if n == 0 {
        return 0;
    }
    let k = needed as u64;
    let floor = if k == 0 { 1 } else { k };
    2 * floor * levels(n) + k
}

/// A request to judge: the items it keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The items it keeps (indices, ascending).
    pub keep: Vec<usize>,
    /// The items it leaves out: every other index below the item count.
    pub removed: Vec<usize>,
    /// The items this candidate tries to remove (a chunk of `keep` of the
    /// request so far).
    pub trying: Vec<usize>,
}

/// Why a run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum End {
    /// A pass of single items removed nothing: 1-minimal.
    Minimal,
    /// The ceiling of judgements was reached first: the smallest request
    /// found so far, not shown to be 1-minimal.
    Ceiling,
}

impl End {
    /// The word in text and JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Ceiling => "candidate-ceiling",
        }
    }
}

/// What a run found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// The items the smallest "same" request keeps (ascending).
    pub kept: Vec<usize>,
    /// The items it leaves out (ascending).
    pub removed: Vec<usize>,
    /// Judgements made.
    pub judgements: u64,
    /// Why it ended.
    pub end: End,
}

/// The next thing the caller does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Judge this candidate, then call [`Driver::answer`].
    Judge(Candidate),
    /// The run is over.
    Done(Outcome),
}

/// Delta debugging over `n` items (module doc, "The search").
#[derive(Debug, Clone)]
pub struct Driver {
    n: usize,
    kept: Vec<usize>,
    chunk: usize,
    pos: usize,
    removed_in_pass: bool,
    ceiling: u64,
    judged: u64,
    pending: Option<Vec<usize>>,
    end: Option<End>,
}

impl Driver {
    /// A run over `n` items that makes at most `ceiling` judgements.
    #[must_use]
    pub fn new(n: usize, ceiling: u64) -> Self {
        Self {
            n,
            kept: (0..n).collect(),
            chunk: n.div_ceil(2).max(1),
            pos: 0,
            removed_in_pass: false,
            ceiling,
            judged: 0,
            pending: None,
            end: None,
        }
    }

    /// Judgements made so far.
    #[must_use]
    pub const fn judgements(&self) -> u64 {
        self.judged
    }

    /// The items the smallest "same" request so far keeps.
    #[must_use]
    pub fn kept(&self) -> &[usize] {
        &self.kept
    }

    fn outcome(&self, end: End) -> Outcome {
        let kept: BTreeSet<usize> = self.kept.iter().copied().collect();
        Outcome {
            kept: self.kept.clone(),
            removed: (0..self.n).filter(|i| !kept.contains(i)).collect(),
            judgements: self.judged,
            end,
        }
    }

    fn candidate(&self, trying: &[usize]) -> Candidate {
        let out: BTreeSet<usize> = trying.iter().copied().collect();
        let keep: Vec<usize> = self
            .kept
            .iter()
            .copied()
            .filter(|i| !out.contains(i))
            .collect();
        let kept: BTreeSet<usize> = keep.iter().copied().collect();
        Candidate {
            removed: (0..self.n).filter(|i| !kept.contains(i)).collect(),
            keep,
            trying: trying.to_vec(),
        }
    }

    /// The next step. Asked again before [`Driver::answer`], it proposes the
    /// same candidate.
    pub fn step(&mut self) -> Step {
        if let Some(end) = self.end {
            return Step::Done(self.outcome(end));
        }
        if let Some(trying) = &self.pending {
            return Step::Judge(self.candidate(trying));
        }
        loop {
            if self.kept.is_empty() {
                return self.finish(End::Minimal);
            }
            if self.pos >= self.kept.len() {
                if self.chunk == 1 {
                    if !self.removed_in_pass {
                        return self.finish(End::Minimal);
                    }
                } else {
                    self.chunk = self.chunk.div_ceil(2);
                }
                self.pos = 0;
                self.removed_in_pass = false;
                continue;
            }
            if self.judged >= self.ceiling {
                return self.finish(End::Ceiling);
            }
            let end = (self.pos + self.chunk).min(self.kept.len());
            let trying = self.kept[self.pos..end].to_vec();
            let step = Step::Judge(self.candidate(&trying));
            self.pending = Some(trying);
            return step;
        }
    }

    fn finish(&mut self, end: End) -> Step {
        self.end = Some(end);
        Step::Done(self.outcome(end))
    }

    /// The judgement of the candidate [`Driver::step`] proposed: `same`
    /// removes its chunk for good. Ignored when no candidate is waiting.
    pub fn answer(&mut self, same: bool) {
        let Some(trying) = self.pending.take() else {
            return;
        };
        self.judged += 1;
        if same {
            let out: BTreeSet<usize> = trying.iter().copied().collect();
            self.kept.retain(|i| !out.contains(i));
            self.removed_in_pass = true;
        } else {
            self.pos += trying.len();
        }
    }
}

/// A whole run with a judge that answers at once: `same(candidate)` for
/// each candidate in turn (tests, and callers whose judge is not async).
pub fn run(n: usize, ceiling: u64, mut same: impl FnMut(&Candidate) -> bool) -> Outcome {
    let mut driver = Driver::new(n, ceiling);
    loop {
        match driver.step() {
            Step::Judge(candidate) => {
                let answer = same(&candidate);
                driver.answer(answer);
            }
            Step::Done(outcome) => return outcome,
        }
    }
}

#[cfg(test)]
mod tests;
