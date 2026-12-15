//! Hidden-parameter candidates (plan 9.13): the names `params discover`
//! tries on one insertion-point class of a flow.
//!
//! Owner: bn-39uj (notes/m6-5-layout.md). Reader: `params discover`
//! (bn-2bvs), which feeds the inventory and the captured scripts in and
//! sends the candidates out. Sans-io: nothing here reads the store.
//!
//! # Sources
//!
//! Three sources, always in this order (the types enforce it: [`Harvest`]
//! takes inventory names, [`Harvest::scripts`] turns it into
//! [`ScriptHarvest`], which takes scripts):
//!
//! 1. **bundled**: the word list `crates/teapot-core/wordlists/param-names.txt`
//!    ([`WORD_LIST`]), written for teapot, licensed like teapot. Its `[params]`
//!    names are query, body and cookie candidates; its `[headers]` names are
//!    header candidates.
//! 2. **observed**: names from the parameter inventory (`params list`), one
//!    [`Harvest::observe`] call per row. A header name is a header candidate.
//!    A query, form, multipart or cookie name is a query, body and cookie
//!    candidate. A JSON path (`$.user.items[].qty`) is parsed as a path
//!    ([`JsonPath`]) and gives each of its object keys (`user`, `items`,
//!    `qty`; a quoted key such as `["a.b"]` whole); indexes give nothing, and
//!    a path that does not parse is refused ([`Refusal::Path`]). Path
//!    segments give nothing.
//! 3. **script**: identifiers in captured script bodies
//!    ([`ScriptHarvest::script`]). The stored body goes through the bounded
//!    decoders of [`crate::decode`] and [`crate::sniff`], then one linear
//!    lexer pass (`script.rs`) takes whole string literals, object keys and
//!    the names of `?name=` and `&name=` pairs inside strings. A pair's
//!    name is a query, body and cookie candidate. A bare literal or key
//!    that starts with `x-` (any case) is a header candidate; any other is a
//!    query, body and cookie candidate. Names shorter than 3 bytes and a
//!    few JavaScript type words are not taken: minified code is full of them.
//!
//! A candidate keeps every source that named it ([`Sources`]), and for a
//! script the lowest flow ID that named it.
//!
//! # The name rule
//!
//! One rule judges every name from every source, in this order. A name
//! that fails it is refused, counted by source and reason
//! ([`RefusalCount`]), and never kept or printed:
//!
//! 1. 1 to [`MAX_NAME`] bytes ([`Refusal::Empty`], [`Refusal::TooLong`]);
//! 2. plain ASCII only. A Unicode lookalike (Cyrillic `е` in `dеbug`,
//!    fullwidth letters) is refused ([`Refusal::NotAscii`]), never mapped to
//!    the name it looks like;
//! 3. no `%` ([`Refusal::Percent`]). A name is never percent-decoded: an
//!    inventory name is already decoded, so decoding again would change
//!    which name the server sees;
//! 4. only ASCII letters, digits, `_`, `-`, `.`, `[` and `]`, starting with a
//!    letter, a digit or `_` ([`Refusal::Character`]);
//! 5. not a secret by the redaction rule ([`Refusal::Secret`]): a name in
//!    which [`Redactor::scrub`] masks anything (a token format, a cloud
//!    key). A name such as `api_key` is a name, not a secret, and stays.
//!
//! Then per class: a header or cookie name with `[` or `]` is not a
//! candidate of that class (those bytes are not allowed in a header or
//! cookie name); it stays a query and body candidate.
//!
//! Comparing names: headers are compared without regard to ASCII case
//! (`X-Debug`, `x-debug` and `X-DEBUG` are one candidate). It is shown in
//! the spelling of its best source, and of those the one that sorts first:
//! the bundled `X-Debug` beats an observed `x-debug` and a script's
//! `X-DEBUG`. Query, body and cookie names are compared
//! exactly: `Debug` and `debug`, and `user_id` and `user-id`, are
//! different names to most servers, so each is its own candidate. Every
//! spelling is judged by the whole rule, the secret check included, before
//! it is compared: the secret formats are case-sensitive, so a header
//! spelling the set calls equal to a held name can still be refused, and a
//! refused spelling adds no provenance and never becomes the shown one. `_` and
//! `-` are different in headers too (a proxy may drop or merge `_` headers;
//! both are worth a try).
//!
//! # Order
//!
//! The set is ordered by class (query, body, cookie, header), then by the
//! best source (bundled, observed, script), then by the name's bytes. The
//! same inputs give the same ordered set whatever order the observed
//! names and the scripts come in.
//!
//! # Caps
//!
//! [`Budget`] is fixed before anything is read, and every cap is charged
//! as input is read, never after the set is built:
//!
//! - at most [`Budget::max_candidates`] candidates and
//!   [`Budget::max_candidate_bytes`] name bytes. The set is bounded at all
//!   times: each name goes into one ordered set as it is read, and while the
//!   set is over a cap its greatest entry is dropped. A key at or past the
//!   smallest one ever dropped is refused at once. So the set never holds
//!   more than the cap plus the name just offered, and it ends as the
//!   candidates that sort first, whatever the order of the input
//!   ([`CandidateSet::capped`] says when a cap left names out). With a cap
//!   of 0 nothing is kept;
//! - at most [`Budget::max_observed`] inventory names read;
//! - at most [`Budget::max_scripts`] scripts, each at most
//!   [`Budget::max_script_bytes`] stored, and [`Budget::max_script_bytes`]
//!   bytes of the UTF-8 text the lexer reads; [`Budget::max_script_total`]
//!   bytes of that text over all scripts. The charset conversion stops
//!   before its output passes what is left for the script, and what it
//!   produced is charged once, so a charset whose characters grow in UTF-8
//!   (windows-1252, UTF-16) cannot carry more text past the caps. The
//!   decoded bytes before the conversion are bounded at twice that
//!   allowance plus 4, more than any text that fits needs. Which scripts
//!   fit the total depends on the order they come in: the reader feeds them
//!   in flow ID order.
//!
//! Every pass is linear: the lexer visits each byte a fixed number of
//! times (twice over: once to prove the script ends, once to feed the
//! names), and look-ups are by hash map and ordered set.
//!
//! # Scripts that are not read
//!
//! A script is read whole or not at all; there is no second try on a part
//! of it. One that is not read is listed with a [`SkipReason`]: binary (not
//! text, or a NUL byte), oversized (over the per-script cap), malformed
//! (an unknown coding, a corrupt stream, a charset teapot does not decode
//! or text that is not valid in it, or a string, comment, template or regular expression that never
//! ends), truncated (the capture is a prefix of the body, or the coded
//! stream ends early) or budget (the total or the script count is spent).

mod script;
#[cfg(test)]
mod tests;

use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;

use serde::Serialize;

use crate::decode::{self, Fault, Limits, Status, TruncationReason};
use crate::edit::json_path::{JsonPath, Segment};
use crate::flow::{FlowId, Headers};
use crate::points::PointClass;
use crate::redact::Redactor;
use crate::shape::Location;
use crate::sniff;

/// The bundled list, as shipped.
const WORD_LIST_TEXT: &str = include_str!("../wordlists/param-names.txt");

/// Longest candidate name, in bytes.
pub const MAX_NAME: usize = 64;

/// The bundled word list: name, version, date and licence, for
/// `version --json` and `THIRD-PARTY-NOTICES`. A test keeps these equal to
/// the list's own header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct WordList {
    /// The list's name.
    pub name: &'static str,
    /// Its version, raised on every change to its names.
    pub version: u32,
    /// The date of that version (`YYYY-MM-DD`).
    pub date: &'static str,
    /// Its SPDX licence expression.
    pub license: &'static str,
    /// The path of the list in the teapot source.
    pub path: &'static str,
}

/// The bundled word list.
pub const WORD_LIST: WordList = WordList {
    name: "teapot-param-names",
    version: 1,
    date: "2026-12-14",
    license: "MIT OR Apache-2.0",
    path: "crates/teapot-core/wordlists/param-names.txt",
};

/// The bundled names: `[params]` names (query, body, cookie) and
/// `[headers]` names, in list order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundledNames {
    /// Query, body and cookie names.
    pub params: Vec<&'static str>,
    /// Request header names.
    pub headers: Vec<&'static str>,
}

impl BundledNames {
    /// How many names the list has.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.params.len() + self.headers.len()
    }

    /// True when the list has no names (a test says it has).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The bundled list's names.
#[must_use]
pub fn bundled() -> &'static BundledNames {
    static NAMES: LazyLock<BundledNames> = LazyLock::new(|| parse_list(WORD_LIST_TEXT));
    &NAMES
}

/// The bundled list's header lines, without the `# `.
pub fn word_list_header() -> impl Iterator<Item = &'static str> {
    WORD_LIST_TEXT
        .lines()
        .take_while(|l| l.starts_with('#'))
        .map(|l| l.trim_start_matches('#').trim_start())
}

fn parse_list(text: &'static str) -> BundledNames {
    let mut names = BundledNames {
        params: Vec::new(),
        headers: Vec::new(),
    };
    let mut headers = false;
    for line in text.lines().skip_while(|l| l.starts_with('#')) {
        let line = line.trim_end_matches('\r');
        match line {
            "" => {}
            "[params]" => headers = false,
            "[headers]" => headers = true,
            name if headers => names.headers.push(name),
            name => names.params.push(name),
        }
    }
    names
}

/// A source of candidate names, in rank order: a name's best source decides
/// where it sorts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// The bundled word list.
    Bundled,
    /// The project's parameter inventory.
    Observed,
    /// A captured script.
    Script,
}

impl Source {
    /// The name, as in JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bundled => "bundled",
            Self::Observed => "observed",
            Self::Script => "script",
        }
    }
}

/// Every source that named a candidate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Sources {
    /// The bundled list has it.
    pub bundled: bool,
    /// The inventory has it.
    pub observed: bool,
    /// A captured script names it.
    pub script: bool,
}

impl Sources {
    const fn add(&mut self, source: Source) {
        match source {
            Source::Bundled => self.bundled = true,
            Source::Observed => self.observed = true,
            Source::Script => self.script = true,
        }
    }

    /// The best source (bundled, then observed, then script).
    #[must_use]
    pub const fn best(&self) -> Option<Source> {
        if self.bundled {
            Some(Source::Bundled)
        } else if self.observed {
            Some(Source::Observed)
        } else if self.script {
            Some(Source::Script)
        } else {
            None
        }
    }
}

/// One candidate: a name to try on one class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Candidate {
    /// The insertion-point class.
    pub class: PointClass,
    /// The name, as it is sent.
    pub name: String,
    /// Every source that named it.
    pub sources: Sources,
    /// For a script source, the lowest flow ID of the scripts that named it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_flow: Option<FlowId>,
}

/// Why a name is not a candidate (module doc, "The name rule").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Refusal {
    /// No bytes.
    Empty,
    /// Longer than [`MAX_NAME`].
    TooLong,
    /// A byte that is not ASCII.
    NotAscii,
    /// A `%`.
    Percent,
    /// Another byte outside the name alphabet, or a bad first byte.
    Character,
    /// The redaction rule finds a secret in it.
    Secret,
    /// An inventory JSON path that does not parse.
    Path,
}

/// How many names a source had refused for one reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RefusalCount {
    /// The source.
    pub source: Source,
    /// The reason.
    pub reason: Refusal,
    /// Names refused: one per name read (an inventory row gives one, a JSON
    /// path one per key, a script one per occurrence).
    pub count: u64,
}

/// Judge `name` by the name rule (module doc). `Ok` for a candidate name.
///
/// # Errors
///
/// The first [`Refusal`] that applies.
pub fn judge(name: &[u8]) -> Result<(), Refusal> {
    alphabet(name)?;
    if is_secret(name) {
        return Err(Refusal::Secret);
    }
    Ok(())
}

/// Rules 1 to 4 of the name rule: length and alphabet.
fn alphabet(name: &[u8]) -> Result<(), Refusal> {
    let Some(&first) = name.first() else {
        return Err(Refusal::Empty);
    };
    if name.len() > MAX_NAME {
        return Err(Refusal::TooLong);
    }
    if !name.is_ascii() {
        return Err(Refusal::NotAscii);
    }
    if name.contains(&b'%') {
        return Err(Refusal::Percent);
    }
    let allowed =
        |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'[' | b']');
    if !(first.is_ascii_alphanumeric() || first == b'_') || !name.iter().all(|&b| allowed(b)) {
        return Err(Refusal::Character);
    }
    Ok(())
}

/// Rule 5: the redaction rule masks something in `name`. A refusal, so the
/// refusal rules (bn-2i78q, [`Redactor::for_refusal`]).
fn is_secret(name: &[u8]) -> bool {
    static REDACTOR: LazyLock<Redactor> = LazyLock::new(|| Redactor::standard().for_refusal());
    REDACTOR.scrub(name) != name
}

/// Whether a name that passed [`judge`] is a candidate of `class`: no
/// brackets in a header or cookie name.
fn fits_class(class: PointClass, name: &[u8]) -> bool {
    match class {
        PointClass::Header | PointClass::Cookie => !name.iter().any(|&b| matches!(b, b'[' | b']')),
        _ => true,
    }
}

/// Which classes a name from a source can go to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Pool {
    /// Query, body and cookie.
    Param,
    /// Header.
    Header,
}

impl Pool {
    const fn takes(self, class: PointClass) -> bool {
        match self {
            Self::Param => matches!(
                class,
                PointClass::Query | PointClass::Body | PointClass::Cookie
            ),
            Self::Header => matches!(class, PointClass::Header),
        }
    }
}

/// The caps of one harvest, fixed before it reads anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Budget {
    /// Most candidates, over every class.
    pub max_candidates: usize,
    /// Most bytes of candidate names, over every class.
    pub max_candidate_bytes: usize,
    /// Most inventory names read.
    pub max_observed: usize,
    /// Most scripts read.
    pub max_scripts: usize,
    /// Most bytes of one script: stored, and as the UTF-8 text the lexer
    /// reads.
    pub max_script_bytes: usize,
    /// Most bytes of script text over all scripts.
    pub max_script_total: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            max_candidates: 10_000,
            max_candidate_bytes: 256 * 1024,
            max_observed: 50_000,
            max_scripts: 128,
            max_script_bytes: crate::discover::MAX_TEXT_BYTES,
            max_script_total: 32 * 1024 * 1024,
        }
    }
}

/// Why a harvest cannot start.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HarvestError {
    /// No class was given.
    #[error("no insertion-point class (one of query, body, header, cookie)")]
    NoClass,
    /// A class that takes no hidden names.
    #[error("point class {0} takes no hidden names (one of query, body, header, cookie)")]
    Unsupported(PointClass),
}

/// One captured script, as stored.
#[derive(Debug, Clone, Copy)]
pub struct Script<'a> {
    /// The flow whose response it is.
    pub flow: FlowId,
    /// The response headers (`Content-Encoding`, `Content-Type`).
    pub headers: &'a Headers,
    /// The stored response body, still in its content coding.
    pub body: &'a [u8],
    /// False when the capture is a prefix of what was sent.
    pub capture_complete: bool,
}

/// Why a script was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SkipReason {
    /// Not text, or text with a NUL byte.
    Binary,
    /// Over the per-script cap.
    Oversized,
    /// Undecodable, or not a complete script.
    Malformed,
    /// The capture or the coded stream ends early.
    Truncated,
    /// The script total or the script count is spent.
    Budget,
}

/// What became of one script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "kebab-case")]
pub enum ScriptOutcome {
    /// Read whole.
    Read {
        /// Names it gave that the name rule accepted, one per occurrence.
        names: usize,
    },
    /// Not read.
    Skipped {
        /// Why.
        reason: SkipReason,
        /// What exactly, in a few words (never the script's bytes).
        detail: &'static str,
    },
}

/// One script's line in the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ScriptReport {
    /// The flow.
    pub flow: FlowId,
    /// What became of it.
    #[serde(flatten)]
    pub outcome: ScriptOutcome,
}

/// The finished candidate set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CandidateSet {
    /// The classes asked for.
    pub classes: Vec<PointClass>,
    /// The candidates, in order (module doc, "Order").
    pub candidates: Vec<Candidate>,
    /// Bytes of all candidate names.
    pub bytes: usize,
    /// True when a cap on candidates or bytes left names out.
    pub capped: bool,
    /// Names refused, by source and reason, in that order.
    pub refused: Vec<RefusalCount>,
    /// Inventory names read.
    pub observed_read: usize,
    /// True when more inventory names came than [`Budget::max_observed`].
    pub observed_cut: bool,
    /// Each script given, at most [`Budget::max_scripts`], in flow order.
    pub scripts: Vec<ScriptReport>,
    /// Scripts given past [`Budget::max_scripts`], not read and not listed.
    pub scripts_unlisted: u64,
    /// Script text bytes charged.
    pub script_bytes: usize,
    /// The caps it ran under.
    pub budget: Budget,
    /// The bundled list it used.
    pub word_list: WordList,
}

impl CandidateSet {
    /// The candidates of one class, in order.
    pub fn of(&self, class: PointClass) -> impl Iterator<Item = &Candidate> {
        self.candidates.iter().filter(move |c| c.class == class)
    }
}

/// The ordering key: class, best source, compared name.
type Key = (PointClass, Source, Box<[u8]>);

struct Entry {
    name: String,
    sources: Sources,
    script_flow: Option<FlowId>,
    rank: Source,
}

/// The bounded set. It always holds the offered candidates whose key sorts
/// below `watermark`, the smallest key a cap ever pushed out, so what it
/// holds is the longest prefix of all offered keys that fits the caps,
/// whatever order they came in.
struct Set {
    map: HashMap<(PointClass, Box<[u8]>), Entry>,
    order: BTreeSet<Key>,
    bytes: usize,
    watermark: Option<Key>,
    max_count: usize,
    max_bytes: usize,
    /// Most entries held at once: the cap plus the one just offered.
    #[cfg(test)]
    peak: usize,
}

impl Set {
    fn new(budget: &Budget) -> Self {
        Self {
            map: HashMap::new(),
            order: BTreeSet::new(),
            bytes: 0,
            watermark: None,
            max_count: budget.max_candidates,
            max_bytes: budget.max_candidate_bytes,
            #[cfg(test)]
            peak: 0,
        }
    }

    /// The compared form of `name` in `class`: lower case for a header.
    fn compared(class: PointClass, name: &[u8]) -> Box<[u8]> {
        if class == PointClass::Header {
            name.to_ascii_lowercase().into()
        } else {
            name.into()
        }
    }

    /// Add `name` (this exact spelling already judged) as a candidate of
    /// `class` from `source`. It merges into an entry the set calls equal, and
    /// may become its shown spelling, only because it was judged itself.
    fn offer(&mut self, class: PointClass, name: &[u8], source: Source, flow: Option<FlowId>) {
        let compared = Self::compared(class, name);
        if let Some(entry) = self.map.get_mut(&(class, compared.clone())) {
            entry.sources.add(source);
            if flow.is_some() {
                entry.script_flow = entry.script_flow.min(flow).or(flow);
            }
            if source == entry.rank && name < entry.name.as_bytes() {
                // The same name in another case (only headers get here):
                // the spelling of the best source that sorts first.
                entry.name = String::from_utf8_lossy(name).into_owned();
            }
            return;
        }
        let key: Key = (class, source, compared.clone());
        if self.watermark.as_ref().is_some_and(|w| key >= *w) {
            return;
        }
        let mut sources = Sources::default();
        sources.add(source);
        self.bytes += name.len();
        self.map.insert(
            (class, compared),
            Entry {
                name: String::from_utf8_lossy(name).into_owned(),
                sources,
                script_flow: flow,
                rank: source,
            },
        );
        self.order.insert(key);
        #[cfg(test)]
        {
            self.peak = self.peak.max(self.map.len());
        }
        while self.order.len() > self.max_count || self.bytes > self.max_bytes {
            let Some(last) = self.order.pop_last() else {
                break;
            };
            if let Some(gone) = self.map.remove(&(last.0, last.2.clone())) {
                self.bytes -= gone.name.len();
            }
            self.watermark = Some(last);
        }
    }

    fn finish(mut self) -> (Vec<Candidate>, usize, bool) {
        let capped = self.watermark.is_some();
        let mut out = Vec::with_capacity(self.order.len());
        for (class, _, compared) in std::mem::take(&mut self.order) {
            if let Some(entry) = self.map.remove(&(class, compared)) {
                debug_assert_eq!(entry.sources.best(), Some(entry.rank));
                out.push(Candidate {
                    class,
                    name: entry.name,
                    sources: entry.sources,
                    script_flow: entry.script_flow,
                });
            }
        }
        (out, self.bytes, capped)
    }
}

/// What both phases share.
struct Inner {
    classes: Vec<PointClass>,
    budget: Budget,
    set: Set,
    refused: HashMap<(Source, Refusal), u64>,
    observed_read: usize,
    observed_cut: bool,
    scripts: Vec<ScriptReport>,
    scripts_unlisted: u64,
    script_bytes: usize,
}

impl Inner {
    /// Judge `name` and offer it to every selected class its pool takes.
    /// Every call is judged in full, the redaction rule included, before any
    /// look-up or cap. There is no "already held" shortcut: the set compares
    /// header names without case, but the secret formats are case-sensitive,
    /// so a spelling the set calls equal can still be a secret (review
    /// th-3dcs6p). And what is refused does not depend on the order of the
    /// input. `Some(true)` when accepted, `None` when no selected class takes
    /// the pool.
    fn take(
        &mut self,
        pool: Pool,
        name: &[u8],
        source: Source,
        flow: Option<FlowId>,
    ) -> Option<bool> {
        if !self.classes.iter().any(|&c| pool.takes(c)) {
            return None;
        }
        let verdict = judge(name);
        if let Err(reason) = verdict {
            *self.refused.entry((source, reason)).or_default() += 1;
            return Some(false);
        }
        for i in 0..self.classes.len() {
            let class = self.classes[i];
            if pool.takes(class) && fits_class(class, name) {
                self.set.offer(class, name, source, flow);
            }
        }
        Some(true)
    }

    fn finish(self) -> CandidateSet {
        let (candidates, bytes, capped) = self.set.finish();
        let mut refused: Vec<RefusalCount> = self
            .refused
            .into_iter()
            .map(|((source, reason), count)| RefusalCount {
                source,
                reason,
                count,
            })
            .collect();
        refused.sort_by_key(|r| (r.source, r.reason));
        let mut scripts = self.scripts;
        scripts.sort_by_key(|s| s.flow);
        CandidateSet {
            classes: self.classes,
            candidates,
            bytes,
            capped,
            refused,
            observed_read: self.observed_read,
            observed_cut: self.observed_cut,
            scripts,
            scripts_unlisted: self.scripts_unlisted,
            script_bytes: self.script_bytes,
            budget: self.budget,
            word_list: WORD_LIST,
        }
    }
}

/// A harvest taking inventory names (the bundled list is already in).
pub struct Harvest {
    inner: Inner,
}

impl Harvest {
    /// Start a harvest for `classes` (query, body, header, cookie; each
    /// kept once, in order) under `budget`, with the bundled list in.
    ///
    /// # Errors
    ///
    /// [`HarvestError`] for no class, or a class that takes no names.
    pub fn new(classes: &[PointClass], budget: Budget) -> Result<Self, HarvestError> {
        let mut kept = Vec::new();
        for &class in classes {
            if !matches!(
                class,
                PointClass::Query | PointClass::Body | PointClass::Header | PointClass::Cookie
            ) {
                return Err(HarvestError::Unsupported(class));
            }
            if !kept.contains(&class) {
                kept.push(class);
            }
        }
        if kept.is_empty() {
            return Err(HarvestError::NoClass);
        }
        let mut inner = Inner {
            classes: kept,
            set: Set::new(&budget),
            budget,
            refused: HashMap::new(),
            observed_read: 0,
            observed_cut: false,
            scripts: Vec::new(),
            scripts_unlisted: 0,
            script_bytes: 0,
        };
        let list = bundled();
        for name in &list.params {
            inner.take(Pool::Param, name.as_bytes(), Source::Bundled, None);
        }
        for name in &list.headers {
            inner.take(Pool::Header, name.as_bytes(), Source::Bundled, None);
        }
        Ok(Self { inner })
    }

    /// One inventory row: its location and name (`params list`). Charged
    /// against [`Budget::max_observed`]; past it nothing more is read.
    pub fn observe(&mut self, location: Location, name: &str) {
        let inner = &mut self.inner;
        if inner.observed_read >= inner.budget.max_observed {
            inner.observed_cut = true;
            return;
        }
        inner.observed_read += 1;
        match location {
            Location::Path => {}
            Location::Header => {
                inner.take(Pool::Header, name.as_bytes(), Source::Observed, None);
            }
            Location::Json => match json_keys(name) {
                Some(keys) => {
                    for key in keys {
                        inner.take(Pool::Param, key.as_bytes(), Source::Observed, None);
                    }
                }
                None => {
                    *inner
                        .refused
                        .entry((Source::Observed, Refusal::Path))
                        .or_default() += 1;
                }
            },
            Location::Query | Location::Form | Location::Multipart | Location::Cookie => {
                inner.take(Pool::Param, name.as_bytes(), Source::Observed, None);
            }
        }
    }

    /// Done with the inventory: take scripts next.
    #[must_use]
    pub fn scripts(self) -> ScriptHarvest {
        ScriptHarvest { inner: self.inner }
    }

    /// The set without scripts.
    #[must_use]
    pub fn finish(self) -> CandidateSet {
        self.inner.finish()
    }
}

/// A harvest taking captured scripts.
pub struct ScriptHarvest {
    inner: Inner,
}

impl ScriptHarvest {
    /// Read one captured script (module doc, "Scripts that are not read").
    /// Its bytes are charged as they are decoded.
    pub fn script(&mut self, script: Script<'_>) {
        let inner = &mut self.inner;
        if inner.scripts.len() >= inner.budget.max_scripts {
            inner.scripts_unlisted += 1;
            return;
        }
        let outcome = read_script(inner, &script);
        inner.scripts.push(ScriptReport {
            flow: script.flow,
            outcome,
        });
    }

    /// The finished set.
    #[must_use]
    pub fn finish(self) -> CandidateSet {
        self.inner.finish()
    }
}

/// The object keys of an inventory JSON path, in order; `None` when it does
/// not parse. The inventory writes every index as `[]` (`$.items[].qty`,
/// [`JsonPath::collapsed`]); that is read as `[0]`, outside quoted keys
/// only, and indexes give no name.
fn json_keys(path: &str) -> Option<Vec<String>> {
    let bytes = path.as_bytes();
    let mut text = String::with_capacity(path.len() + 8);
    let mut i = 0;
    let mut from = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                // A quoted key: to its closing quote, past escapes.
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
            }
            b'[' if bytes.get(i + 1) == Some(&b']') => {
                text.push_str(path.get(from..i)?);
                text.push_str("[0]");
                i += 2;
                from = i;
            }
            _ => i += 1,
        }
    }
    text.push_str(path.get(from..)?);
    let parsed = JsonPath::parse(&text).ok()?;
    Some(
        parsed
            .segments()
            .iter()
            .filter_map(|s| match s {
                Segment::Key(key) => Some(key.clone()),
                Segment::Index(_) => None,
            })
            .collect(),
    )
}

const fn skipped(reason: SkipReason, detail: &'static str) -> ScriptOutcome {
    ScriptOutcome::Skipped { reason, detail }
}

fn read_script(inner: &mut Inner, script: &Script<'_>) -> ScriptOutcome {
    let budget = inner.budget;
    if !script.capture_complete {
        return skipped(SkipReason::Truncated, "the capture is a prefix of the body");
    }
    if script.body.len() > budget.max_script_bytes {
        return skipped(
            SkipReason::Oversized,
            "the stored body is over the script cap",
        );
    }
    let remaining = budget.max_script_total.saturating_sub(inner.script_bytes);
    if remaining == 0 {
        return skipped(SkipReason::Budget, "the script byte total is spent");
    }
    // The text the lexer reads may be at most `allowance` bytes of UTF-8:
    // the per-script cap, or what is left of the total when that is less.
    let allowance = remaining.min(budget.max_script_bytes);
    let over = if remaining < budget.max_script_bytes {
        skipped(SkipReason::Budget, "the script byte total is spent")
    } else {
        skipped(
            SkipReason::Oversized,
            "the script text is over the script cap",
        )
    };
    // The decoded bytes are bounded too. Text that fits never needs more:
    // UTF-16 gives at least one byte of UTF-8 for two, and a byte order mark
    // is at most 3 bytes.
    let limits = Limits {
        max_output: allowance.saturating_mul(2).saturating_add(4),
        max_input: budget.max_script_bytes,
        ..Limits::default()
    };
    let Ok(decoded) = decode::decode_body(script.headers, script.body, &limits) else {
        return skipped(
            SkipReason::Malformed,
            "an unknown or too deep content coding",
        );
    };
    match decoded.status {
        Status::Complete => {}
        Status::Truncated {
            reason: TruncationReason::OutputLimit | TruncationReason::RatioLimit,
        } => return over,
        Status::Truncated {
            reason: TruncationReason::InputLimit,
        } => {
            return skipped(
                SkipReason::Oversized,
                "the stored body is over the script cap",
            );
        }
        Status::Malformed {
            fault: Fault::UnexpectedEnd,
            ..
        } => return skipped(SkipReason::Truncated, "the coded stream ends early"),
        Status::Malformed { .. } => {
            return skipped(SkipReason::Malformed, "the coded stream is corrupt");
        }
        Status::WindowTooLarge { .. } => {
            return skipped(
                SkipReason::Oversized,
                "the coded stream asks for too large a window",
            );
        }
    }
    let data = decoded.data;
    if data.is_empty() {
        return ScriptOutcome::Read { names: 0 };
    }
    let verdict = sniff::sniff_message(script.headers, &data);
    // The conversion stops before its output passes the allowance, and
    // what it produced is charged: the one script budget.
    let Some(text) = verdict
        .kind
        .is_text()
        .then(|| verdict.text(&data, allowance))
        .flatten()
    else {
        return skipped(SkipReason::Binary, "the body is not text");
    };
    inner.script_bytes += text.text.len();
    if text.truncated {
        return over;
    }
    if text.lossy {
        return skipped(
            SkipReason::Malformed,
            "the charset is not supported, or the text is not valid in it",
        );
    }
    if text.text.contains('\0') {
        return skipped(SkipReason::Binary, "the text holds a NUL byte");
    }
    // Read whole or not at all: one pass proves the script ends, a second
    // feeds each name to the bounded set as it is found. Nothing is
    // collected in between.
    if let Err(detail) = script::names(&text.text, &mut |_, _| {}) {
        return skipped(SkipReason::Malformed, detail);
    }
    let mut names = 0;
    let flow = Some(script.flow);
    let read = script::names(&text.text, &mut |pool, name| {
        if inner.take(pool, name, Source::Script, flow) == Some(true) {
            names += 1;
        }
    });
    debug_assert!(read.is_ok());
    ScriptOutcome::Read { names }
}
