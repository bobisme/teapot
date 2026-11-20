//! Structural JSON diff: paths added, removed and changed; key order ignored.
//!
//! # Rules
//!
//! - Objects are compared by key, so key order and whitespace never matter.
//!   (A repeated key keeps its last value, as `serde_json` parses it.)
//! - Arrays are compared by index. An element inserted at the front therefore
//!   reports every later index as changed: this is a positional diff, which
//!   is stable and says exactly where the two documents differ.
//! - A value whose type differs, or a scalar whose value differs, is one
//!   `changed` entry at its path. A subtree present on one side only is one
//!   `added` or `removed` entry at its root, not one per leaf.
//! - Numbers are compared as `serde_json` parses them: `1` and `1.0` differ.
//!
//! Paths look like `$.items[0].qty`; a key that is not a plain identifier is
//! written `$["a b"]`. Each key shown is cut to 64 characters and each value
//! preview to 120, so a hostile document cannot make the report large.
//!
//! # Bounds
//!
//! The caller parses with [`parse`], which refuses nesting deeper than 128 (the
//! `serde_json` limit) and inputs over
//! [`DiffLimits::max_structured_bytes`](super::DiffLimits::max_structured_bytes).
//! The walk visits each node of the smaller shared structure once: steps are at
//! most the node count of both documents. Only the first
//! [`DiffLimits::max_changes`](super::DiffLimits::max_changes) changes are kept;
//! `total_changes` still counts all of them.
//!
//! Owner: bn-xdq.

use std::fmt::Write as _;

use schemars::JsonSchema;
use serde::Serialize;
use serde_json::Value;

use super::{Budget, DiffLimits};

/// Deepest nesting the walk follows. `serde_json` refuses documents deeper
/// than 128, so this is a second guard for values built another way.
const MAX_DEPTH: usize = 160;
/// Characters of one key shown in a path.
const KEY_CHARS: usize = 64;
/// Characters of one value preview.
const PREVIEW_CHARS: usize = 120;

/// What happened at a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum JsonChangeKind {
    /// Present in `b` only.
    Added,
    /// Present in `a` only.
    Removed,
    /// Present in both with a different value or type.
    Changed,
}

/// One difference between two JSON documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct JsonChange {
    /// Where, as `$.a[0].b`.
    pub path: String,
    /// What happened.
    pub kind: JsonChangeKind,
    /// The value in `a` as compact JSON, cut short; `null` when absent.
    pub before: Option<String>,
    /// The value in `b` as compact JSON, cut short; `null` when absent.
    pub after: Option<String>,
}

/// The structural difference between two JSON documents.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct JsonDiff {
    /// The first changes found, in document order (object keys in the map's
    /// order, which is sorted).
    pub changes: Vec<JsonChange>,
    /// Every change found, including those not listed.
    pub total_changes: u64,
    /// `changes` is shorter than `total_changes`, or nesting went past the
    /// walk's depth limit.
    pub truncated: bool,
}

impl JsonDiff {
    /// True when the documents are equal as values.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.total_changes == 0
    }
}

/// Parse a JSON document, refusing nesting over 128 and any trailing bytes.
///
/// # Errors
/// The `serde_json` error: invalid JSON, too deep, or trailing characters.
pub fn parse(text: &str) -> Result<Value, serde_json::Error> {
    serde_json::from_str(text)
}

enum Seg<'a> {
    Key(&'a str),
    Index(usize),
}

struct Walk<'a, 'l> {
    path: Vec<Seg<'a>>,
    out: JsonDiff,
    limits: &'l DiffLimits,
    budget: &'l mut Budget,
}

/// Diff two parsed documents.
pub fn diff_json(a: &Value, b: &Value, limits: &DiffLimits, budget: &mut Budget) -> JsonDiff {
    let mut walk = Walk {
        path: Vec::new(),
        out: JsonDiff::default(),
        limits,
        budget,
    };
    walk.visit(a, b, 0);
    walk.out.truncated |= walk.out.changes.len() as u64 != walk.out.total_changes;
    walk.out
}

impl<'a> Walk<'a, '_> {
    fn record(&mut self, kind: JsonChangeKind, before: Option<&Value>, after: Option<&Value>) {
        self.out.total_changes += 1;
        if self.out.changes.len() >= self.limits.max_changes {
            return;
        }
        self.out.changes.push(JsonChange {
            path: render_path(&self.path),
            kind,
            before: before.map(preview),
            after: after.map(preview),
        });
    }

    fn visit(&mut self, a: &'a Value, b: &'a Value, depth: usize) {
        self.budget.count(1);
        if depth > MAX_DEPTH {
            self.out.truncated = true;
            return;
        }
        match (a, b) {
            (Value::Object(x), Value::Object(y)) => {
                for (key, va) in x {
                    self.path.push(Seg::Key(key));
                    match y.get(key) {
                        Some(vb) => self.visit(va, vb, depth + 1),
                        None => self.record(JsonChangeKind::Removed, Some(va), None),
                    }
                    self.path.pop();
                }
                for (key, vb) in y {
                    if !x.contains_key(key) {
                        self.budget.count(1);
                        self.path.push(Seg::Key(key));
                        self.record(JsonChangeKind::Added, None, Some(vb));
                        self.path.pop();
                    }
                }
            }
            (Value::Array(x), Value::Array(y)) => {
                for (i, (va, vb)) in x.iter().zip(y).enumerate() {
                    self.path.push(Seg::Index(i));
                    self.visit(va, vb, depth + 1);
                    self.path.pop();
                }
                for (i, va) in x.iter().enumerate().skip(y.len()) {
                    self.budget.count(1);
                    self.path.push(Seg::Index(i));
                    self.record(JsonChangeKind::Removed, Some(va), None);
                    self.path.pop();
                }
                for (i, vb) in y.iter().enumerate().skip(x.len()) {
                    self.budget.count(1);
                    self.path.push(Seg::Index(i));
                    self.record(JsonChangeKind::Added, None, Some(vb));
                    self.path.pop();
                }
            }
            _ => {
                if a != b {
                    self.record(JsonChangeKind::Changed, Some(a), Some(b));
                }
            }
        }
    }
}

fn cut(text: &str, chars: usize) -> String {
    let mut out: String = text.chars().take(chars).collect();
    if text.chars().nth(chars).is_some() {
        out.push('\u{2026}');
    }
    out
}

fn preview(value: &Value) -> String {
    cut(&value.to_string(), PREVIEW_CHARS)
}

fn render_path(path: &[Seg<'_>]) -> String {
    let mut out = String::from("$");
    for seg in path {
        match seg {
            Seg::Index(i) => {
                let _ = write!(out, "[{i}]");
            }
            Seg::Key(key) => {
                let shown = cut(key, KEY_CHARS);
                let plain = !key.is_empty()
                    && key.len() <= KEY_CHARS
                    && !key.starts_with(|c: char| c.is_ascii_digit())
                    && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                if plain {
                    out.push('.');
                    out.push_str(&shown);
                } else {
                    let quoted = serde_json::to_string(&shown).unwrap_or_default();
                    let _ = write!(out, "[{quoted}]");
                }
            }
        }
    }
    out
}
