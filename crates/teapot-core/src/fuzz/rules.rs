//! Fuzz positions, attack modes, match and extract rules.
//!
//! One or more positions (`--at` specs or `§markers§`, `crate::points::spec`)
//! combined by `--mode sniper|pitchfork|cluster`; match rules in the filter
//! language on the response (`status:200 res.body:"admin"`); extract rules
//! (regex, linear time, or a JSON path) whose values go to
//! `fuzz_results.extracted` redacted by the engine.
//!
//! Sans-io: nothing here sends, reads a clock or touches a file.
//!
//! # Modes
//!
//! A [`Shape`] says how many positions there are and how many payloads each
//! list holds; [`Shape::combos`] then yields, for each request, which payload
//! of which list goes to which position ([`Assign`]). The order is fixed (the
//! same shape gives the same requests, so a result's `seq` names the same
//! request on every run).
//!
//! | Mode | Lists | Requests | Order |
//! |---|---|---|---|
//! | `sniper` | exactly one | positions x payloads | position by position; every payload at one, the others untouched |
//! | `pitchfork` | one per position (or one, used at every position) | the shortest list | the *i*-th payload of every list at once |
//! | `cluster` | one per position (or one, used at every position) | the product of the lists | the last position runs fastest |
//!
//! [`Shape::total`] is exact and saturates at `u64::MAX` (a cluster of three
//! 100,000-payload lists is not a number a request budget has to hold).
//!
//! # Match rules
//!
//! [`MatchRule`] is a logged-out rule (`crate::session::logged_out`): the
//! filter language restricted to terms about the response (`status:`,
//! `res.header:`, `res.body:`, `type:`). Every term that would read the
//! request or the flow is refused with the reason, so a rule that can never
//! hold is an error at the command line, not a run of misses. A body term
//! reads at most the first 16 KiB of the decoded body.
//!
//! # Extract rules
//!
//! `NAME=regex:PATTERN` keeps the first capture group of the first match (the
//! whole match when the pattern has no group); `NAME=json:PATH` keeps the
//! value at a JSON path (`user.id`, `$.items[0].name`). The body scanned is
//! at most [`MAX_EXTRACT_SCAN`] bytes, a pattern at most
//! [`MAX_PATTERN_LEN`] bytes with a compiled size the regex crate bounds, and a
//! value is cut to [`MAX_EXTRACT_VALUE`] bytes. A rule that finds nothing gives
//! no value. Values are the target's bytes: the engine redacts them before
//! they are stored and the CLI escapes them.
//!
//! Owner: bn-1hcj (M5, notes/m5-layout.md).

use std::fmt;

use regex::bytes::{Regex, RegexBuilder};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::edit::json_path::{JsonPath, locate};
use crate::flow::Response;
use crate::session::logged_out::{CompiledRule, RuleError};

/// Most extract rules in one run.
pub const MAX_EXTRACTS: usize = 8;

/// Longest extract rule name, in bytes.
pub const MAX_EXTRACT_NAME: usize = 32;

/// Longest regex or JSON path in an extract rule, in bytes.
pub const MAX_PATTERN_LEN: usize = 512;

/// Most body bytes an extract rule reads.
pub const MAX_EXTRACT_SCAN: usize = 1024 * 1024;

/// Longest extracted value, in bytes.
pub const MAX_EXTRACT_VALUE: usize = 256;

/// Largest compiled regex, in bytes (the regex crate's own limit).
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// How the payload lists meet the positions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// One list, one position at a time (the default).
    #[default]
    Sniper,
    /// One list per position, walked together.
    Pitchfork,
    /// One list per position, every combination.
    Cluster,
}

impl Mode {
    /// The word on the command line and in the result.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sniper => "sniper",
            Self::Pitchfork => "pitchfork",
            Self::Cluster => "cluster",
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why positions and lists do not make a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ShapeError {
    /// No position to write to.
    #[error("no position to fuzz: give --at, or a --raw template with § markers")]
    NoPositions,
    /// No payload list.
    #[error("no payload list: give --payloads")]
    NoLists,
    /// Sniper takes one list.
    #[error(
        "--mode sniper takes one --payloads list ({lists} given); use --mode pitchfork or cluster for one list per position"
    )]
    SniperLists {
        /// How many lists were given.
        lists: usize,
    },
    /// Pitchfork and cluster take one list per position, or one for all.
    #[error(
        "--mode {mode} takes one --payloads list or one per position: {positions} position(s) and {lists} list(s)"
    )]
    ListCount {
        /// The mode.
        mode: Mode,
        /// How many positions.
        positions: usize,
        /// How many lists.
        lists: usize,
    },
    /// A list with no payload.
    #[error("payload list {index} (counting from 1) has no payload")]
    EmptyList {
        /// Its place, from 1.
        index: usize,
    },
}

/// One payload at one position of one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Assign {
    /// The position (an index into the selected points or the template's
    /// positions).
    pub position: usize,
    /// The list the payload comes from.
    pub list: usize,
    /// Which payload of that list.
    pub item: usize,
}

/// Positions, lists and mode: how many requests there are and which.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shape {
    mode: Mode,
    positions: usize,
    lens: Vec<usize>,
}

impl Shape {
    /// A shape of `positions` positions and lists of `lens` payloads.
    ///
    /// # Errors
    ///
    /// [`ShapeError`]: nothing to write to or from, a list count the mode
    /// does not take, or an empty list.
    pub fn new(mode: Mode, positions: usize, lens: Vec<usize>) -> Result<Self, ShapeError> {
        if positions == 0 {
            return Err(ShapeError::NoPositions);
        }
        if lens.is_empty() {
            return Err(ShapeError::NoLists);
        }
        match mode {
            Mode::Sniper if lens.len() != 1 => {
                return Err(ShapeError::SniperLists { lists: lens.len() });
            }
            Mode::Pitchfork | Mode::Cluster if lens.len() != 1 && lens.len() != positions => {
                return Err(ShapeError::ListCount {
                    mode,
                    positions,
                    lists: lens.len(),
                });
            }
            _ => {}
        }
        if let Some(i) = lens.iter().position(|&n| n == 0) {
            return Err(ShapeError::EmptyList { index: i + 1 });
        }
        Ok(Self {
            mode,
            positions,
            lens,
        })
    }

    /// The mode.
    #[must_use]
    pub const fn mode(&self) -> Mode {
        self.mode
    }

    /// How many positions.
    #[must_use]
    pub const fn positions(&self) -> usize {
        self.positions
    }

    /// The list a position takes its payload from.
    const fn list_of(&self, position: usize) -> usize {
        if self.lens.len() == 1 { 0 } else { position }
    }

    /// The requests, exactly; `u64::MAX` when more.
    #[must_use]
    pub fn total(&self) -> u64 {
        let count = |n: usize| u128::try_from(n).unwrap_or(u128::MAX);
        let total: u128 = match self.mode {
            Mode::Sniper => count(self.positions).saturating_mul(count(self.lens[0])),
            Mode::Pitchfork => (0..self.positions)
                .map(|p| count(self.lens[self.list_of(p)]))
                .min()
                .unwrap_or(0),
            Mode::Cluster => (0..self.positions).fold(1u128, |acc, p| {
                acc.saturating_mul(count(self.lens[self.list_of(p)]))
            }),
        };
        u64::try_from(total).unwrap_or(u64::MAX)
    }

    /// The requests in order, each as the payloads to write.
    #[must_use]
    pub fn combos(&self) -> Combos {
        Combos {
            shape: self.clone(),
            at: vec![
                0;
                match self.mode {
                    Mode::Sniper => 2,
                    Mode::Pitchfork => 1,
                    Mode::Cluster => self.positions,
                }
            ],
            done: false,
        }
    }
}

/// The requests of a [`Shape`], in order.
#[derive(Debug, Clone)]
pub struct Combos {
    shape: Shape,
    /// Sniper: `[position, item]`. Pitchfork: `[item]`. Cluster: the item
    /// of each position.
    at: Vec<usize>,
    done: bool,
}

impl Iterator for Combos {
    type Item = Vec<Assign>;

    fn next(&mut self) -> Option<Vec<Assign>> {
        if self.done {
            return None;
        }
        let shape = &self.shape;
        let out: Vec<Assign>;
        match shape.mode {
            Mode::Sniper => {
                out = vec![Assign {
                    position: self.at[0],
                    list: 0,
                    item: self.at[1],
                }];
                self.at[1] += 1;
                if self.at[1] >= shape.lens[0] {
                    self.at[1] = 0;
                    self.at[0] += 1;
                    if self.at[0] >= shape.positions {
                        self.done = true;
                    }
                }
            }
            Mode::Pitchfork => {
                let item = self.at[0];
                out = (0..shape.positions)
                    .map(|position| Assign {
                        position,
                        list: shape.list_of(position),
                        item,
                    })
                    .collect();
                let shortest = (0..shape.positions)
                    .map(|p| shape.lens[shape.list_of(p)])
                    .min()
                    .unwrap_or(0);
                self.at[0] += 1;
                if self.at[0] >= shortest {
                    self.done = true;
                }
            }
            Mode::Cluster => {
                out = (0..shape.positions)
                    .map(|position| Assign {
                        position,
                        list: shape.list_of(position),
                        item: self.at[position],
                    })
                    .collect();
                // The odometer: the last position runs fastest.
                let mut p = shape.positions;
                loop {
                    if p == 0 {
                        self.done = true;
                        break;
                    }
                    p -= 1;
                    self.at[p] += 1;
                    if self.at[p] < shape.lens[shape.list_of(p)] {
                        break;
                    }
                    self.at[p] = 0;
                }
            }
        }
        Some(out)
    }
}

// ---- match -------------------------------------------------------------------------

/// A match rule: the filter language over the response.
#[derive(Debug, Clone)]
pub struct MatchRule(CompiledRule);

impl MatchRule {
    /// Checks and compiles `text`.
    ///
    /// # Errors
    ///
    /// [`RuleError`]: not a filter, or a term that is not about the
    /// response.
    pub fn parse(text: &str) -> Result<Self, RuleError> {
        CompiledRule::parse(text).map(Self)
    }

    /// The rule text.
    #[must_use]
    pub fn text(&self) -> &str {
        self.0.text()
    }

    /// True when the response matches. `body` is the decoded body (the
    /// rule reads at most its first 16 KiB); `has_body` is false for a
    /// response with no body section.
    #[must_use]
    pub fn matches(&self, response: &Response, body: &[u8], has_body: bool) -> bool {
        self.0.matches(response, body, has_body)
    }
}

// ---- extract -----------------------------------------------------------------------

/// Why text is not an extract rule.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ExtractError {
    /// Not `NAME=regex:PATTERN` or `NAME=json:PATH`.
    #[error(
        "bad --extract \"{given}\": the form is NAME=regex:PATTERN or NAME=json:PATH (for example token=regex:\"csrf\":\"([a-z0-9]+)\" or id=json:user.id)"
    )]
    Form {
        /// The text, cut to 80 characters.
        given: String,
    },
    /// A name that is empty, long or has odd characters.
    #[error(
        "bad --extract name \"{name}\": 1 to {MAX_EXTRACT_NAME} letters, digits, `-`, `_` and `.`"
    )]
    Name {
        /// The name, cut to 40 characters.
        name: String,
    },
    /// The pattern or path is empty or too long.
    #[error("the --extract {name} pattern is empty or longer than {MAX_PATTERN_LEN} bytes")]
    Length {
        /// The rule's name.
        name: String,
    },
    /// The regex does not compile (or is too large).
    #[error("the --extract {name} regex is not valid: {why}")]
    Regex {
        /// The rule's name.
        name: String,
        /// The regex crate's message, cut to 200 characters.
        why: String,
    },
    /// The JSON path does not parse.
    #[error("the --extract {name} JSON path is not valid: {why}")]
    Path {
        /// The rule's name.
        name: String,
        /// What is wrong.
        why: String,
    },
    /// More than [`MAX_EXTRACTS`] rules, or one name twice.
    #[error("at most {MAX_EXTRACTS} --extract rules, with different names")]
    Many,
}

fn clip(text: &str, n: usize) -> String {
    // bn-13yf: never cut before the record: a long text that could hide a
    // credential is withheld whole.
    crate::redact::cut_for_message(text, n)
}

#[derive(Debug, Clone)]
enum Finder {
    Regex(Regex),
    Json(JsonPath),
}

/// One extract rule.
#[derive(Debug, Clone)]
pub struct ExtractRule {
    name: String,
    finder: Finder,
}

impl ExtractRule {
    /// Parses `NAME=regex:PATTERN` or `NAME=json:PATH`.
    ///
    /// # Errors
    ///
    /// [`ExtractError`].
    pub fn parse(text: &str) -> Result<Self, ExtractError> {
        let form = || ExtractError::Form {
            given: clip(text, 80),
        };
        let (name, rest) = text.split_once('=').ok_or_else(form)?;
        if name.is_empty()
            || name.len() > MAX_EXTRACT_NAME
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        {
            return Err(ExtractError::Name {
                name: clip(name, 40),
            });
        }
        let (kind, pattern) = rest.split_once(':').ok_or_else(form)?;
        if pattern.is_empty() || pattern.len() > MAX_PATTERN_LEN {
            return Err(ExtractError::Length {
                name: name.to_owned(),
            });
        }
        let finder = match kind {
            "regex" => RegexBuilder::new(pattern)
                .size_limit(REGEX_SIZE_LIMIT)
                .dfa_size_limit(REGEX_SIZE_LIMIT)
                .build()
                .map(Finder::Regex)
                .map_err(|e| ExtractError::Regex {
                    name: name.to_owned(),
                    why: clip(&e.to_string().replace('\n', " "), 200),
                })?,
            "json" => {
                JsonPath::parse(pattern)
                    .map(Finder::Json)
                    .map_err(|e| ExtractError::Path {
                        name: name.to_owned(),
                        why: format!("{} at offset {}", e.reason, e.offset),
                    })?
            }
            _ => return Err(form()),
        };
        Ok(Self {
            name: name.to_owned(),
            finder,
        })
    }

    /// Parses every rule; at most [`MAX_EXTRACTS`], names distinct.
    ///
    /// # Errors
    ///
    /// [`ExtractError`].
    pub fn parse_all<I, S>(texts: I) -> Result<Vec<Self>, ExtractError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut rules: Vec<Self> = Vec::new();
        for text in texts {
            let rule = Self::parse(text.as_ref())?;
            if rules.len() >= MAX_EXTRACTS || rules.iter().any(|r| r.name == rule.name) {
                return Err(ExtractError::Many);
            }
            rules.push(rule);
        }
        Ok(rules)
    }

    /// The rule's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The value in `body` (the decoded body), at most
    /// [`MAX_EXTRACT_VALUE`] bytes, or `None` when the rule finds nothing.
    /// Never panics, on any bytes.
    #[must_use]
    pub fn apply(&self, body: &[u8]) -> Option<String> {
        let body = body.get(..MAX_EXTRACT_SCAN).unwrap_or(body);
        let value: Vec<u8> = match &self.finder {
            Finder::Regex(re) => {
                let caps = re.captures(body)?;
                let m = caps.get(1).or_else(|| caps.get(0))?;
                m.as_bytes().to_vec()
            }
            Finder::Json(path) => {
                let span = locate(body, path).ok()?;
                let literal = body.get(span.start..span.end)?;
                match serde_json::from_slice::<serde_json::Value>(literal) {
                    Ok(serde_json::Value::String(s)) => s.into_bytes(),
                    _ => literal.to_vec(),
                }
            }
        };
        Some(cut(&value))
    }
}

/// `value` as text, at most [`MAX_EXTRACT_VALUE`] bytes, cut on a character
/// boundary.
fn cut(value: &[u8]) -> String {
    let text = String::from_utf8_lossy(value);
    if text.len() <= MAX_EXTRACT_VALUE {
        return text.into_owned();
    }
    let mut end = MAX_EXTRACT_VALUE;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

#[cfg(test)]
mod tests;
