//! The body and header models behind a [`super::Baseline`], and the
//! comparison of a candidate against them. See the parent module doc for
//! the rules; this file is the mechanics.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::classes::{self, ClassCtx};
use super::{
    Change, ChangeKind, GREEDY_WINDOW, MAX_ALIGN_CELLS, MAX_CHANGES, MAX_MODELLED_BODY,
    MAX_PATH_BYTES, MAX_REGIONS, Note, Region, VOLATILE_HEADERS, VOLATILE_KEYS,
};
use crate::flow::Headers;

// ---------------------------------------------------------------------------
// Units: one region's normalised text and what varies in it.

/// Which token positions of a unit vary on their own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mask {
    /// Nothing varied.
    Stable,
    /// These token positions varied (sorted, distinct).
    Positions(Vec<u32>),
    /// The whole region varies (its token count changed, it is missing from
    /// some sample, or its name says so).
    Whole,
}

/// One region of the first sample: its normalised text and mask.
#[derive(Debug, Clone)]
pub struct Unit {
    pub text: Box<str>,
    pub count: u32,
    pub mask: Mask,
}

impl Unit {
    fn new(text: String, count: u32) -> Self {
        Self {
            text: text.into_boxed_str(),
            count,
            mask: Mask::Stable,
        }
    }

    fn whole(&mut self) {
        self.mask = Mask::Whole;
    }

    fn masked(&self, position: usize) -> bool {
        match &self.mask {
            Mask::Stable => false,
            Mask::Whole => true,
            Mask::Positions(p) => {
                u32::try_from(position).is_ok_and(|x| p.binary_search(&x).is_ok())
            }
        }
    }

    /// Learn from another sample's text for the same region.
    fn merge(&mut self, text: &str, count: u32, steps: &mut u64) {
        if self.mask == Mask::Whole || &*self.text == text {
            return;
        }
        if count != self.count {
            self.whole();
            return;
        }
        let mut varied = Vec::new();
        for (i, (a, b)) in classes::tokens(&self.text)
            .zip(classes::tokens(text))
            .enumerate()
        {
            *steps = steps.saturating_add(1);
            if a != b {
                varied.push(u32::try_from(i).unwrap_or(u32::MAX));
            }
        }
        let merged = match std::mem::replace(&mut self.mask, Mask::Stable) {
            Mask::Positions(mut old) => {
                old.extend(varied);
                old.sort_unstable();
                old.dedup();
                old
            }
            _ => varied,
        };
        self.mask = Mask::Positions(merged);
    }

    /// The candidate's text for this region equals it outside the mask.
    fn matches(&self, text: &str, count: u32, steps: &mut u64) -> bool {
        match &self.mask {
            Mask::Whole => true,
            _ if count != self.count => false,
            Mask::Stable => {
                *steps = steps.saturating_add(u64::from(count));
                &*self.text == text
            }
            Mask::Positions(_) => classes::tokens(&self.text)
                .zip(classes::tokens(text))
                .enumerate()
                .all(|(i, (a, b))| {
                    *steps = steps.saturating_add(1);
                    a == b || self.masked(i)
                }),
        }
    }
}

// ---------------------------------------------------------------------------
// The similarity tally: token multisets of the two sides.

/// Word tokens kept on each side, for the Dice similarity.
#[derive(Default)]
pub struct Tally<'a> {
    counts: HashMap<&'a str, [u64; 2]>,
    totals: [u64; 2],
}

impl<'a> Tally<'a> {
    fn add(&mut self, side: usize, token: &'a str) {
        if classes::is_word_token(token) {
            if let Some(n) = self.counts.entry(token).or_default().get_mut(side) {
                *n += 1;
            }
            if let Some(n) = self.totals.get_mut(side) {
                *n += 1;
            }
        }
    }

    /// The tokens of `unit` outside its mask, on the baseline side.
    fn baseline(&mut self, unit: &'a Unit) {
        if unit.mask == Mask::Whole {
            return;
        }
        for (i, t) in classes::tokens(&unit.text).enumerate() {
            if !unit.masked(i) {
                self.add(0, t);
            }
        }
    }

    /// The tokens of a candidate text, outside `unit`'s mask when paired.
    fn candidate(&mut self, unit: Option<&Unit>, text: &'a str) {
        if unit.is_some_and(|u| u.mask == Mask::Whole) {
            return;
        }
        for (i, t) in classes::tokens(text).enumerate() {
            if !unit.is_some_and(|u| u.masked(i)) {
                self.add(1, t);
            }
        }
    }

    /// Both sides hold the same unit text.
    fn both(&mut self, unit: &'a Unit) {
        if unit.mask == Mask::Whole {
            return;
        }
        for (i, t) in classes::tokens(&unit.text).enumerate() {
            if !unit.masked(i) {
                self.add(0, t);
                self.add(1, t);
            }
        }
    }

    /// Dice coefficient, 1.0 when both sides kept nothing.
    pub fn value(&self) -> f64 {
        let total = self.totals[0] + self.totals[1];
        if total == 0 {
            return 1.0;
        }
        let shared: u64 = self.counts.values().map(|[a, b]| (*a).min(*b)).sum();
        #[allow(
            clippy::cast_precision_loss,
            reason = "token counts are below 2^52 (bodies are capped)"
        )]
        let raw = 2.0 * shared as f64 / total as f64;
        raw
    }
}

/// The changes found so far, capped at [`MAX_CHANGES`].
#[derive(Default)]
pub struct Changes {
    pub list: Vec<Change>,
    pub more: bool,
    /// A body region changed (the similarity cannot be 1.0).
    pub body: bool,
}

impl Changes {
    pub fn push(&mut self, region: Region, change: ChangeKind) {
        if !matches!(region, Region::Status | Region::Header { .. }) {
            self.body = true;
        }
        if self.list.len() < MAX_CHANGES {
            self.list.push(Change { region, change });
        } else {
            self.more = true;
        }
    }
}

// ---------------------------------------------------------------------------
// Segments: lines of text, or the tags and text runs of HTML.

/// How a text body is cut into regions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeqKind {
    /// By line.
    Text,
    /// At markup boundaries: each tag, and each text run between tags.
    Html,
}

/// One segment of a text body.
#[derive(Debug, Clone)]
pub struct Seg {
    pub unit: Unit,
    /// 1-based line (text) or node (HTML) number in its own body.
    pub at: u32,
    /// The tag name of an HTML tag segment (lower case, at most 32 bytes).
    pub tag: Option<Box<str>>,
}

impl Seg {
    fn region(&self, kind: SeqKind) -> Region {
        match (kind, &self.tag) {
            (SeqKind::Text, _) => Region::Line { line: self.at },
            (SeqKind::Html, Some(tag)) => Region::HtmlTag {
                node: self.at,
                tag: tag.to_string(),
            },
            (SeqKind::Html, None) => Region::HtmlText { node: self.at },
        }
    }
}

fn tag_name(tag: &str) -> Box<str> {
    let inner = tag.trim_start_matches('<');
    let (slash, rest) = inner.strip_prefix('/').map_or(("", inner), |r| ("/", r));
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '!'))
        .take(32)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    format!("{slash}{name}").into_boxed_str()
}

/// Cut `text` into segments, normalised. Past [`MAX_REGIONS`] the rest is
/// one segment.
pub fn segments(
    text: &str,
    kind: SeqKind,
    ctx: ClassCtx,
    steps: &mut u64,
    cut: &mut bool,
) -> Vec<Seg> {
    let mut out = Vec::new();
    let mut push = |raw: &str, at: usize, tag: Option<Box<str>>, out: &mut Vec<Seg>| {
        let (norm, count) = classes::normalise(raw, ctx, steps);
        if count > 0 {
            out.push(Seg {
                unit: Unit::new(norm, count),
                at: u32::try_from(at).unwrap_or(u32::MAX),
                tag,
            });
        }
    };
    match kind {
        SeqKind::Text => {
            let mut rest = text;
            let mut line = 1usize;
            while !rest.is_empty() {
                if out.len() + 1 >= MAX_REGIONS {
                    *cut = true;
                    push(rest, line, None, &mut out);
                    break;
                }
                let (head, tail) = rest.split_once('\n').unwrap_or((rest, ""));
                push(head, line, None, &mut out);
                rest = tail;
                line += 1;
            }
        }
        SeqKind::Html => {
            let mut rest = text;
            let mut node = 1usize;
            while !rest.is_empty() {
                if out.len() + 1 >= MAX_REGIONS {
                    *cut = true;
                    push(rest, node, None, &mut out);
                    break;
                }
                let lt = rest.find('<').unwrap_or(rest.len());
                if lt > 0 {
                    let before = out.len();
                    push(&rest[..lt], node, None, &mut out);
                    node += usize::from(out.len() > before);
                    rest = &rest[lt..];
                    continue;
                }
                // `rest` starts with `<`: the tag runs to the next `>`.
                let end = rest.find('>').map_or(rest.len(), |g| g + 1);
                let tag = &rest[..end];
                let before = out.len();
                push(tag, node, Some(tag_name(tag)), &mut out);
                node += usize::from(out.len() > before);
                rest = &rest[end..];
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Alignment of two segment lists by exact text.

/// Matched pairs `(i, j)`, increasing in both, and whether a middle was too
/// large to align (it is then one unmatched run).
pub struct Aligned {
    pub pairs: Vec<(usize, usize)>,
    pub cut: bool,
}

/// Align `a` and `b` (normalised texts): common prefix, common suffix, and
/// a longest common subsequence of the middle when it has at most
/// [`MAX_ALIGN_CELLS`] cells.
pub fn align(a: &[&str], b: &[&str], steps: &mut u64) -> Aligned {
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let room = a.len().min(b.len()) - prefix;
    let suffix = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take(room)
        .take_while(|(x, y)| x == y)
        .count();
    *steps = steps.saturating_add((prefix + suffix) as u64);
    let mut pairs: Vec<(usize, usize)> = (0..prefix).map(|i| (i, i)).collect();
    let (ma, mb) = (&a[prefix..a.len() - suffix], &b[prefix..b.len() - suffix]);
    let mut cut = false;
    if !ma.is_empty() && !mb.is_empty() {
        if ma.len().saturating_mul(mb.len()) <= MAX_ALIGN_CELLS {
            pairs.extend(
                lcs(ma, mb, steps)
                    .into_iter()
                    .map(|(i, j)| (i + prefix, j + prefix)),
            );
        } else {
            cut = true;
        }
    }
    pairs.extend((0..suffix).map(|k| (a.len() - suffix + k, b.len() - suffix + k)));
    Aligned { pairs, cut }
}

/// Longest common subsequence by dynamic programming over interned texts.
/// `a.len() * b.len()` is at most [`MAX_ALIGN_CELLS`], so the shorter side
/// is at most its square root and a `u16` holds every length.
fn lcs<'s>(left: &[&'s str], right: &[&'s str], steps: &mut u64) -> Vec<(usize, usize)> {
    let mut ids: HashMap<&'s str, u32> = HashMap::new();
    let mut intern = |s: &'s str| -> u32 {
        let next = u32::try_from(ids.len()).unwrap_or(u32::MAX);
        *ids.entry(s).or_insert(next)
    };
    let ia: Vec<u32> = left.iter().map(|s| intern(s)).collect();
    let ib: Vec<u32> = right.iter().map(|s| intern(s)).collect();
    let (rows, cols) = (ia.len(), ib.len());
    let width = cols + 1;
    let mut table = vec![0u16; (rows + 1) * width];
    let at = |table: &[u16], r: usize, c: usize| table.get(r * width + c).copied().unwrap_or(0);
    for r in (0..rows).rev() {
        for c in (0..cols).rev() {
            let value = if ia.get(r) == ib.get(c) {
                at(&table, r + 1, c + 1).saturating_add(1)
            } else {
                at(&table, r + 1, c).max(at(&table, r, c + 1))
            };
            if let Some(cell) = table.get_mut(r * width + c) {
                *cell = value;
            }
        }
    }
    *steps = steps.saturating_add((rows * cols) as u64);
    let mut out = Vec::new();
    let (mut r, mut c) = (0, 0);
    while r < rows && c < cols {
        if ia.get(r) == ib.get(c) {
            out.push((r, c));
            r += 1;
            c += 1;
        } else if at(&table, r + 1, c) >= at(&table, r, c + 1) {
            r += 1;
        } else {
            c += 1;
        }
    }
    out
}

/// The unmatched runs between matched pairs: `(a range, b range)`.
pub fn runs(
    pairs: &[(usize, usize)],
    n: usize,
    m: usize,
) -> Vec<(std::ops::Range<usize>, std::ops::Range<usize>)> {
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    for &(pi, pj) in pairs.iter().chain(std::iter::once(&(n, m))) {
        if pi > i || pj > j {
            out.push((i..pi, j..pj));
        }
        i = pi + 1;
        j = pj + 1;
    }
    out
}

/// A text body as segments.
#[derive(Debug, Clone)]
pub struct SeqModel {
    pub kind: SeqKind,
    pub segs: Vec<Seg>,
    /// `gaps[i]`: some sample had segments inserted or removed just before
    /// `segs[i]` (`gaps[segs.len()]`: at the end).
    pub gaps: Vec<bool>,
}

impl SeqModel {
    pub fn new(kind: SeqKind, segs: Vec<Seg>) -> Self {
        let gaps = vec![false; segs.len() + 1];
        Self { kind, segs, gaps }
    }

    /// Learn from another sample's segments.
    pub fn learn(&mut self, other: &[Seg], steps: &mut u64, notes: &mut BTreeSet<Note>) {
        let a: Vec<&str> = self.segs.iter().map(|s| &*s.unit.text).collect();
        let b: Vec<&str> = other.iter().map(|s| &*s.unit.text).collect();
        let aligned = align(&a, &b, steps);
        if aligned.cut {
            notes.insert(Note::AlignmentCut);
        }
        for (ra, rb) in runs(&aligned.pairs, a.len(), b.len()) {
            if ra.len() == rb.len() {
                for (i, j) in ra.zip(rb) {
                    if let (Some(seg), Some(o)) = (self.segs.get_mut(i), other.get(j)) {
                        seg.unit.merge(&o.unit.text, o.unit.count, steps);
                    }
                }
            } else {
                for gap in ra.start..=ra.end {
                    if let Some(g) = self.gaps.get_mut(gap) {
                        *g = true;
                    }
                }
                for i in ra {
                    if let Some(seg) = self.segs.get_mut(i) {
                        seg.unit.whole();
                    }
                }
            }
        }
    }

    /// Compare a candidate's segments.
    pub fn compare<'a>(
        &'a self,
        cand: &'a [Seg],
        steps: &mut u64,
        tally: &mut Tally<'a>,
        changes: &mut Changes,
    ) {
        let a: Vec<&str> = self.segs.iter().map(|s| &*s.unit.text).collect();
        let b: Vec<&str> = cand.iter().map(|s| &*s.unit.text).collect();
        let aligned = align(&a, &b, steps);
        for &(i, _) in &aligned.pairs {
            if let Some(seg) = self.segs.get(i) {
                tally.both(&seg.unit);
            }
        }
        for (ra, rb) in runs(&aligned.pairs, a.len(), b.len()) {
            if ra.len() == rb.len() {
                for (i, j) in ra.zip(rb) {
                    if let (Some(seg), Some(c)) = (self.segs.get(i), cand.get(j)) {
                        self.pair(seg, c, steps, tally, changes);
                    }
                }
                continue;
            }
            self.unequal_run(ra, rb, cand, steps, tally, changes);
        }
    }

    fn pair<'a>(
        &'a self,
        seg: &'a Seg,
        c: &'a Seg,
        steps: &mut u64,
        tally: &mut Tally<'a>,
        changes: &mut Changes,
    ) {
        tally.baseline(&seg.unit);
        tally.candidate(Some(&seg.unit), &c.unit.text);
        if !seg.unit.matches(&c.unit.text, c.unit.count, steps) {
            changes.push(seg.region(self.kind), ChangeKind::Changed);
        }
    }

    /// A run where the candidate has more or fewer segments than the
    /// baseline: pair in order where the masked texts match (looking at most
    /// [`GREEDY_WINDOW`] candidate segments ahead), then judge what is left.
    fn unequal_run<'a>(
        &'a self,
        ra: std::ops::Range<usize>,
        rb: std::ops::Range<usize>,
        cand: &'a [Seg],
        steps: &mut u64,
        tally: &mut Tally<'a>,
        changes: &mut Changes,
    ) {
        let gap_varies = (ra.start..=ra.end).any(|g| self.gaps.get(g).copied().unwrap_or(false));
        let mut next = rb.start;
        let mut used = vec![false; rb.len()];
        for i in ra {
            let Some(seg) = self.segs.get(i) else {
                continue;
            };
            let window = next..(next + GREEDY_WINDOW).min(rb.end);
            let found = window.into_iter().find(|&j| {
                cand.get(j)
                    .is_some_and(|c| seg.unit.matches(&c.unit.text, c.unit.count, steps))
            });
            if let Some(j) = found {
                if let Some(u) = used.get_mut(j - rb.start) {
                    *u = true;
                }
                if let Some(c) = cand.get(j) {
                    tally.baseline(&seg.unit);
                    tally.candidate(Some(&seg.unit), &c.unit.text);
                }
                next = j + 1;
            } else if seg.unit.mask != Mask::Whole {
                tally.baseline(&seg.unit);
                changes.push(seg.region(self.kind), ChangeKind::Removed);
            }
        }
        for (k, j) in rb.enumerate() {
            if used.get(k).copied().unwrap_or(true) {
                continue;
            }
            let Some(c) = cand.get(j) else { continue };
            if gap_varies {
                continue;
            }
            tally.candidate(None, &c.unit.text);
            changes.push(c.region(self.kind), ChangeKind::Added);
        }
    }

    /// The regions that vary, in order.
    pub fn varying(&self, out: &mut Vec<Region>) {
        for seg in &self.segs {
            if seg.unit.mask != Mask::Stable {
                out.push(seg.region(self.kind));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// JSON: leaves by path.

/// The type of a JSON leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonKind {
    Str,
    Num,
    Bool,
    Null,
    EmptyObject,
    EmptyArray,
}

/// One leaf of a JSON document.
#[derive(Debug, Clone)]
pub struct Leaf {
    pub kind: JsonKind,
    pub unit: Unit,
}

/// A flattened JSON document.
#[derive(Debug, Clone, Default)]
pub struct Flat {
    pub leaves: BTreeMap<Box<str>, Leaf>,
    pub arrays: BTreeMap<Box<str>, usize>,
}

pub fn is_volatile_key(key: &str) -> bool {
    let squashed: String = key
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | '.'))
        .take(40)
        .flat_map(char::to_lowercase)
        .collect();
    VOLATILE_KEYS.contains(&squashed.as_str())
}

pub fn render_key(path: &mut String, key: &str) {
    let plain = !key.is_empty()
        && key.len() <= 64
        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !key.starts_with(|c: char| c.is_ascii_digit());
    if plain {
        path.push('.');
        path.push_str(key);
    } else {
        // Long or odd keys: quoted, and at most 64 bytes plus a hash.
        path.push_str("[\"");
        if key.len() <= 64 {
            path.extend(key.chars().flat_map(char::escape_default));
        } else {
            let mut end = 32;
            while !key.is_char_boundary(end) {
                end -= 1;
            }
            path.extend(key[..end].chars().flat_map(char::escape_default));
            let digest = Sha256::digest(key.as_bytes());
            path.push_str("...#");
            hex8(path, &digest);
        }
        path.push_str("\"]");
    }
}

/// The map key for a rendered path: the path itself, or when it is over
/// [`MAX_PATH_BYTES`] its start and a hash of the whole.
pub fn path_key(path: &str) -> Box<str> {
    if path.len() <= MAX_PATH_BYTES {
        return path.into();
    }
    let mut end = MAX_PATH_BYTES - 24;
    while !path.is_char_boundary(end) {
        end -= 1;
    }
    let digest = Sha256::digest(path.as_bytes());
    let mut out = String::with_capacity(MAX_PATH_BYTES);
    out.push_str(&path[..end]);
    out.push_str("...#");
    hex8(&mut out, &digest);
    out.into_boxed_str()
}

/// The first 8 bytes of `digest` in hex.
fn hex8(out: &mut String, digest: &[u8]) {
    for b in digest.iter().take(8) {
        let _ = write!(out, "{b:02x}");
    }
}

/// Flatten a document without recursion. `None` when it has more than
/// [`MAX_REGIONS`] leaves (the caller then compares it as text).
pub fn flatten(doc: &Value, ctx: ClassCtx, steps: &mut u64) -> Option<Flat> {
    enum Step<'v> {
        Visit(&'v Value, bool),
        Pop(usize),
        Key(&'v str, &'v Value, bool),
        Index(usize, &'v Value),
    }
    let mut flat = Flat::default();
    let mut path = String::from("$");
    let mut stack = vec![Step::Visit(doc, false)];
    while let Some(step) = stack.pop() {
        *steps = steps.saturating_add(1);
        match step {
            Step::Pop(len) => path.truncate(len),
            Step::Key(key, value, volatile) => {
                let len = path.len();
                render_key(&mut path, key);
                stack.push(Step::Pop(len));
                stack.push(Step::Visit(value, volatile || is_volatile_key(key)));
            }
            Step::Index(i, value) => {
                let len = path.len();
                let _ = write!(path, "[{i}]");
                stack.push(Step::Pop(len));
                stack.push(Step::Visit(value, false));
            }
            Step::Visit(value, volatile) => {
                let (kind, text): (JsonKind, std::borrow::Cow<'_, str>) = match value {
                    Value::Object(map) if !map.is_empty() => {
                        for (k, v) in map.iter().rev() {
                            stack.push(Step::Key(k, v, volatile));
                        }
                        continue;
                    }
                    Value::Array(items) if !items.is_empty() => {
                        flat.arrays.insert(path_key(&path), items.len());
                        for (i, v) in items.iter().enumerate().rev() {
                            stack.push(Step::Index(i, v));
                        }
                        continue;
                    }
                    Value::Object(_) => (JsonKind::EmptyObject, "{}".into()),
                    Value::Array(_) => (JsonKind::EmptyArray, "[]".into()),
                    Value::String(s) => (JsonKind::Str, s.as_str().into()),
                    Value::Number(n) => (JsonKind::Num, n.to_string().into()),
                    Value::Bool(b) => (JsonKind::Bool, if *b { "true" } else { "false" }.into()),
                    Value::Null => (JsonKind::Null, "null".into()),
                };
                if flat.leaves.len() >= MAX_REGIONS {
                    return None;
                }
                let (norm, count) = classes::normalise(&text, ctx, steps);
                let mut unit = Unit::new(norm, count);
                if volatile {
                    unit.whole();
                }
                flat.leaves.insert(path_key(&path), Leaf { kind, unit });
            }
        }
    }
    Some(flat)
}

/// A JSON body: leaves by path, and the arrays whose length varied.
#[derive(Debug, Clone)]
pub struct JsonModel {
    pub flat: Flat,
    pub arrays_vary: BTreeSet<Box<str>>,
}

/// The array paths that are prefixes of `path` (`$.a[3].b` has `$.a`).
fn array_prefixes(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('[')
        .filter(|(i, _)| path.as_bytes().get(i + 1).is_some_and(u8::is_ascii_digit))
        .map(|(i, _)| &path[..i])
}

impl JsonModel {
    pub const fn new(flat: Flat) -> Self {
        Self {
            flat,
            arrays_vary: BTreeSet::new(),
        }
    }

    pub fn learn(&mut self, other: &Flat, steps: &mut u64) {
        for (path, leaf) in &mut self.flat.leaves {
            match other.leaves.get(path) {
                Some(o) if o.kind == leaf.kind => {
                    leaf.unit.merge(&o.unit.text, o.unit.count, steps);
                }
                _ => leaf.unit.whole(),
            }
        }
        for (path, o) in &other.leaves {
            if !self.flat.leaves.contains_key(path) {
                let mut unit = o.unit.clone();
                unit.whole();
                self.flat
                    .leaves
                    .insert(path.clone(), Leaf { kind: o.kind, unit });
            }
        }
        for (path, len) in &self.flat.arrays {
            if other.arrays.get(path) != Some(len) {
                self.arrays_vary.insert(path.clone());
            }
        }
        for path in other.arrays.keys() {
            if !self.flat.arrays.contains_key(path) {
                self.arrays_vary.insert(path.clone());
            }
        }
    }

    pub fn compare<'a>(
        &'a self,
        cand: &'a Flat,
        steps: &mut u64,
        tally: &mut Tally<'a>,
        changes: &mut Changes,
    ) {
        let region = |p: &str| Region::Json { path: p.to_owned() };
        for (path, leaf) in &self.flat.leaves {
            *steps = steps.saturating_add(1);
            match cand.leaves.get(path) {
                None => {
                    if leaf.unit.mask != Mask::Whole {
                        tally.baseline(&leaf.unit);
                        changes.push(region(path), ChangeKind::Removed);
                    }
                }
                Some(c) if c.kind != leaf.kind => {
                    if leaf.unit.mask != Mask::Whole {
                        tally.baseline(&leaf.unit);
                        tally.candidate(None, &c.unit.text);
                        changes.push(region(path), ChangeKind::Kind);
                    }
                }
                Some(c) => {
                    tally.baseline(&leaf.unit);
                    tally.candidate(Some(&leaf.unit), &c.unit.text);
                    if !leaf.unit.matches(&c.unit.text, c.unit.count, steps) {
                        changes.push(region(path), ChangeKind::Changed);
                    }
                }
            }
        }
        for (path, c) in &cand.leaves {
            *steps = steps.saturating_add(1);
            if self.flat.leaves.contains_key(path) || c.unit.mask == Mask::Whole {
                continue;
            }
            if array_prefixes(path).any(|p| self.arrays_vary.contains(p)) {
                continue;
            }
            tally.candidate(None, &c.unit.text);
            changes.push(region(path), ChangeKind::Added);
        }
    }

    pub fn varying(&self, out: &mut Vec<Region>) {
        for (path, leaf) in &self.flat.leaves {
            if leaf.unit.mask != Mask::Stable {
                out.push(Region::Json {
                    path: path.to_string(),
                });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Bodies.

/// A body as one sample has it, before models are merged.
#[derive(Debug, Clone)]
pub enum Parsed {
    /// Over [`MAX_MODELLED_BODY`] or binary: SHA-256 and length.
    Opaque {
        hash: [u8; 32],
        len: u64,
        oversize: bool,
    },
    /// A JSON document.
    Json(Flat),
    /// Text cut into segments.
    Seq(SeqKind, Vec<Seg>),
}

fn looks_json(content_type: Option<&[u8]>, text: &str) -> bool {
    content_type.is_some_and(|ct| ct.to_ascii_lowercase().windows(4).any(|w| w == b"json"))
        || text.trim_start().starts_with(['{', '['])
}

fn looks_html(content_type: Option<&[u8]>, text: &str) -> bool {
    content_type.is_some_and(|ct| {
        let ct = ct.to_ascii_lowercase();
        ct.windows(4).any(|w| w == b"html") || ct.windows(3).any(|w| w == b"xml")
    }) || text.trim_start().starts_with('<')
}

/// Read one body. `cut` is set when a region cap was hit.
pub fn parse(
    body: &[u8],
    headers: &Headers,
    ctx: ClassCtx,
    steps: &mut u64,
    cut: &mut bool,
) -> Parsed {
    let probe = body
        .get(..crate::challenge::MAX_BODY_PREFIX + 1)
        .unwrap_or(body);
    let oversize = body.len() > MAX_MODELLED_BODY;
    if oversize || crate::filter::eval::is_binary_body(probe) {
        *steps = steps.saturating_add(body.len() as u64 / 64 + 1);
        return Parsed::Opaque {
            hash: Sha256::digest(body).into(),
            len: body.len() as u64,
            oversize,
        };
    }
    let text = String::from_utf8_lossy(body);
    let content_type = headers.get(b"content-type");
    if looks_json(content_type, &text)
        && let Ok(doc) = crate::diff::json::parse(&text)
    {
        *steps = steps.saturating_add(body.len() as u64);
        if let Some(flat) = flatten(&doc, ctx, steps) {
            return Parsed::Json(flat);
        }
        *cut = true;
    }
    let kind = if looks_html(content_type, &text) {
        SeqKind::Html
    } else {
        SeqKind::Text
    };
    Parsed::Seq(kind, segments(&text, kind, ctx, steps, cut))
}

/// The body part of a baseline.
#[derive(Debug, Clone)]
pub enum BodyModel {
    Opaque {
        hashes: Vec<[u8; 32]>,
        min: u64,
        max: u64,
        oversize: bool,
    },
    Json(JsonModel),
    Seq(SeqModel),
}

impl BodyModel {
    pub fn new(first: Parsed) -> Self {
        match first {
            Parsed::Opaque {
                hash,
                len,
                oversize,
            } => Self::Opaque {
                hashes: vec![hash],
                min: len,
                max: len,
                oversize,
            },
            Parsed::Json(flat) => Self::Json(JsonModel::new(flat)),
            Parsed::Seq(kind, segs) => Self::Seq(SeqModel::new(kind, segs)),
        }
    }

    /// Learn from another sample. A sample of another kind is not learned
    /// from (the baseline is then the first sample's, with a note).
    pub fn learn(&mut self, other: &Parsed, steps: &mut u64, notes: &mut BTreeSet<Note>) {
        match (self, other) {
            (
                Self::Opaque {
                    hashes,
                    min,
                    max,
                    oversize,
                },
                Parsed::Opaque {
                    hash,
                    len,
                    oversize: o,
                },
            ) => {
                if !hashes.contains(hash) {
                    hashes.push(*hash);
                }
                *min = (*min).min(*len);
                *max = (*max).max(*len);
                *oversize |= *o;
            }
            (Self::Json(model), Parsed::Json(flat)) => model.learn(flat, steps),
            (Self::Seq(model), Parsed::Seq(kind, segs)) if model.kind == *kind => {
                model.learn(segs, steps, notes);
            }
            _ => {
                notes.insert(Note::Unstable);
            }
        }
    }

    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Opaque { .. } => "opaque",
            Self::Json(_) => "json",
            Self::Seq(SeqModel {
                kind: SeqKind::Text,
                ..
            }) => "text",
            Self::Seq(_) => "html",
        }
    }

    /// Compare a candidate body.
    pub fn compare<'a>(
        &'a self,
        cand: &'a Parsed,
        steps: &mut u64,
        tally: &mut Tally<'a>,
        changes: &mut Changes,
        notes: &mut BTreeSet<Note>,
    ) {
        match (self, cand) {
            (
                Self::Opaque {
                    hashes,
                    min,
                    max,
                    oversize,
                },
                Parsed::Opaque {
                    hash,
                    len,
                    oversize: o,
                },
            ) => {
                if *oversize || *o {
                    notes.insert(Note::HashedOver);
                }
                if hashes.contains(hash) {
                    return;
                }
                let spread = max - min;
                let within =
                    *len >= min.saturating_sub(spread) && *len <= max.saturating_add(spread);
                if hashes.len() > 1 && within {
                    notes.insert(Note::LengthOnly);
                    return;
                }
                changes.push(Region::Body, ChangeKind::Changed);
            }
            (Self::Json(model), Parsed::Json(flat)) => model.compare(flat, steps, tally, changes),
            (Self::Seq(model), Parsed::Seq(kind, segs)) if model.kind == *kind => {
                model.compare(segs, steps, tally, changes);
            }
            _ => {
                if matches!(cand, Parsed::Opaque { oversize: true, .. })
                    || matches!(self, Self::Opaque { oversize: true, .. })
                {
                    notes.insert(Note::HashedOver);
                }
                changes.push(Region::Body, ChangeKind::Kind);
            }
        }
    }

    pub fn varying(&self, out: &mut Vec<Region>) {
        match self {
            Self::Opaque { hashes, .. } => {
                if hashes.len() > 1 {
                    out.push(Region::Body);
                }
            }
            Self::Json(model) => model.varying(out),
            Self::Seq(model) => model.varying(out),
        }
    }
}

// ---------------------------------------------------------------------------
// Headers.

/// The headers compared: every name outside [`VOLATILE_HEADERS`], lower
/// case, its values joined; `set-cookie` by cookie names only.
pub fn header_units(headers: &Headers, ctx: ClassCtx, steps: &mut u64) -> BTreeMap<String, Unit> {
    let mut joined: BTreeMap<String, String> = BTreeMap::new();
    for h in headers.iter().take(MAX_REGIONS) {
        let name = String::from_utf8_lossy(h.name()).to_ascii_lowercase();
        if VOLATILE_HEADERS.contains(&name.as_str()) {
            continue;
        }
        let raw = String::from_utf8_lossy(h.value());
        let value = if name == "set-cookie" {
            raw.split(['=', ';'])
                .next()
                .unwrap_or_default()
                .trim()
                .to_owned()
        } else {
            raw.into_owned()
        };
        let entry = joined.entry(name).or_default();
        if !entry.is_empty() {
            entry.push('\n');
        }
        entry.push_str(&value);
    }
    joined
        .into_iter()
        .map(|(name, value)| {
            let (norm, count) = classes::normalise(&value, ctx, steps);
            (name, Unit::new(norm, count))
        })
        .collect()
}

/// Headers of a baseline: their units, merged.
#[derive(Debug, Clone, Default)]
pub struct HeaderModel {
    pub units: BTreeMap<String, Unit>,
}

impl HeaderModel {
    pub fn learn(&mut self, other: &BTreeMap<String, Unit>, steps: &mut u64) {
        for (name, unit) in &mut self.units {
            match other.get(name) {
                Some(o) => unit.merge(&o.text, o.count, steps),
                None => unit.whole(),
            }
        }
        for (name, o) in other {
            if !self.units.contains_key(name) {
                let mut unit = o.clone();
                unit.whole();
                self.units.insert(name.clone(), unit);
            }
        }
    }

    pub fn compare(&self, cand: &BTreeMap<String, Unit>, steps: &mut u64, changes: &mut Changes) {
        let region = |name: &str| Region::Header {
            name: name.chars().take(64).collect(),
        };
        for (name, unit) in &self.units {
            match cand.get(name) {
                None if unit.mask != Mask::Whole => changes.push(region(name), ChangeKind::Removed),
                Some(c) if !unit.matches(&c.text, c.count, steps) => {
                    changes.push(region(name), ChangeKind::Changed);
                }
                _ => {}
            }
        }
        for name in cand.keys() {
            if !self.units.contains_key(name) {
                changes.push(region(name), ChangeKind::Added);
            }
        }
    }

    pub fn varying(&self, out: &mut Vec<Region>) {
        for (name, unit) in &self.units {
            if unit.mask != Mask::Stable {
                out.push(Region::Header {
                    name: name.chars().take(64).collect(),
                });
            }
        }
    }
}
