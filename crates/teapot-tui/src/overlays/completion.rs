//! The completion popover: field names, and values seen in the project (hosts,
//! tags, sessions); shared with the command line (bn-fh0).
//!
//! Three parts:
//!
//! - [`Popover`]: a short list of [`Candidate`]s drawn over the screen next to
//!   an input line, with a selection. It knows nothing about filters, so the
//!   command line (bn-fh0) uses it for command names too.
//! - [`SeenValues`]: the distinct hosts, tags and sessions seen so far, each
//!   kept sorted and bounded ([`MAX_VALUES`] per field). The filter bar fills
//!   hosts from the rows the engine bridge delivers (each Dirty, and the rows
//!   a filter query brings back); tags and sessions come from a
//!   [`ValueSource`] when one is set (see `filter_bar`).
//! - [`complete`]: what to offer at the cursor of filter text. After a bare
//!   word: the field names starting with it (`sta` offers `status:` and
//!   `state:`). After `host:`, `tag:` or `session:`: the values seen. After
//!   `is:`, `has:`, `state:`, `in:`, `status:`, `method:` and `scheme:`: their
//!   fixed values. [`Completion::apply`] puts the chosen one into the text.
//!
//! Owner: bn-13v.

use std::collections::BTreeSet;
use std::ops::Range;

use teapot_core::filter::fields::{self, FieldKind};

use crate::render_backend::cols::display_cols;
use crate::render_backend::grid::escape;
use crate::render_backend::surface::needs_escape;
use crate::render_backend::{Line, Rect, Role, Span, Surface};

/// Most distinct values kept per field. Past it new values are not added
/// (the oldest-seen are kept): completion is a convenience, memory is not.
pub const MAX_VALUES: usize = 4_096;

/// Longest value kept, in bytes (a hostile host name is not stored whole).
pub const MAX_VALUE_LEN: usize = 256;

/// Most rows the popover shows.
pub const POPOVER_ROWS: usize = 8;

/// The hit target of a popover row (the index is the candidate's).
pub const ITEM: &str = "completion.item";

/// One thing the popover offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// What is shown and, by default, inserted.
    pub label: String,
    /// What is inserted (`status:` for the field `status`).
    pub insert: String,
    /// A muted note after the label (a field's summary).
    pub detail: String,
}

impl Candidate {
    /// A candidate shown as `label` that inserts `insert`.
    #[must_use]
    pub fn new(label: impl Into<String>, insert: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            insert: insert.into(),
            detail: String::new(),
        }
    }

    /// The same candidate with a note.
    #[must_use]
    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = detail.into();
        self
    }
}

/// A list of candidates with a selection, drawn by [`Popover::draw`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Popover {
    items: Vec<Candidate>,
    selected: usize,
}

impl Popover {
    /// A popover over `items`, the first selected.
    #[must_use]
    pub const fn new(items: Vec<Candidate>) -> Self {
        Self { items, selected: 0 }
    }

    /// The candidates.
    #[must_use]
    pub fn items(&self) -> &[Candidate] {
        &self.items
    }

    /// Whether there is nothing to offer.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Index of the selected candidate.
    #[must_use]
    pub const fn selected_index(&self) -> usize {
        self.selected
    }

    /// The selected candidate.
    #[must_use]
    pub fn selected(&self) -> Option<&Candidate> {
        self.items.get(self.selected)
    }

    /// Selects the next candidate (wraps).
    pub const fn next(&mut self) {
        if !self.items.is_empty() {
            self.selected = (self.selected + 1) % self.items.len();
        }
    }

    /// Selects the previous candidate (wraps).
    pub const fn prev(&mut self) {
        if !self.items.is_empty() {
            self.selected = (self.selected + self.items.len() - 1) % self.items.len();
        }
    }

    /// Selects candidate `i` if there is one.
    pub const fn select(&mut self, i: usize) {
        if i < self.items.len() {
            self.selected = i;
        }
    }

    /// Draws the popover with its left edge at column `x`, just above the
    /// row `line` (below it when there is no room above), and records each
    /// row as [`ITEM`] for clicks. At most [`POPOVER_ROWS`] rows, scrolled to
    /// keep the selection in view.
    pub fn draw(&self, surface: &mut Surface<'_, '_>, line: Rect, x: u16) {
        if self.items.is_empty() {
            return;
        }
        let screen = surface.area();
        let shown = self.items.len().min(POPOVER_ROWS);
        let first = self.selected.saturating_sub(shown - 1);
        // What is drawn is escaped (a label can hold a host or a tag as
        // traffic named it) and measured in columns.
        let at_most = usize::from(screen.width);
        let texts: Vec<(String, String)> = self.items[first..first + shown]
            .iter()
            .map(|c| (escape(&c.label, at_most).0, escape(&c.detail, at_most).0))
            .collect();
        let width = texts
            .iter()
            .map(|(label, detail)| display_cols(label) + display_cols(detail) + 3)
            .max()
            .unwrap_or(0)
            .min(usize::from(screen.width));
        let Ok(width) = u16::try_from(width) else {
            return;
        };
        let Ok(height) = u16::try_from(shown) else {
            return;
        };
        let y = if line.y >= screen.y + height {
            line.y - height
        } else {
            line.bottom()
        };
        let x = x.min(screen.right().saturating_sub(width));
        let area = Rect::new(x, y, width, height).intersection(screen);
        surface.fill(area, Role::Text.style().reverse());
        for (row, (i, (label, detail))) in texts
            .iter()
            .enumerate()
            .map(|(n, t)| (first + n, t))
            .enumerate()
        {
            let Ok(row) = u16::try_from(row) else { break };
            let rect = area.row(row);
            let role = if i == self.selected {
                Role::Selected
            } else {
                Role::Text
            };
            let mut spans = vec![
                Span::styled(" ", role.style()),
                Span::styled(label.as_str(), role.style()),
            ];
            if !detail.is_empty() {
                spans.push(Span::styled("  ", role.style()));
                spans.push(Span::role(detail.as_str(), Role::Muted));
            }
            surface.fill(rect, role.style());
            surface.line(rect, &Line::from_spans(spans));
            surface.record_hit(rect, ITEM, i);
        }
    }
}

/// A field whose values the project supplies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ValueField {
    /// `host:`.
    Host,
    /// `tag:`.
    Tag,
    /// `session:`.
    Session,
}

impl ValueField {
    /// Every value field.
    pub const ALL: [Self; 3] = [Self::Host, Self::Tag, Self::Session];

    const fn index(self) -> usize {
        match self {
            Self::Host => 0,
            Self::Tag => 1,
            Self::Session => 2,
        }
    }

    /// The field's name in a filter.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Tag => "tag",
            Self::Session => "session",
        }
    }

    const fn of(kind: FieldKind) -> Option<Self> {
        match kind {
            FieldKind::Host => Some(Self::Host),
            FieldKind::Tag => Some(Self::Tag),
            FieldKind::Session => Some(Self::Session),
            _ => None,
        }
    }
}

/// The distinct hosts, tags and sessions seen. See the module docs.
#[derive(Debug, Clone, Default)]
pub struct SeenValues {
    sets: [BTreeSet<String>; 3],
}

impl SeenValues {
    /// Records `value` for `field`. Values are kept lower case for hosts,
    /// as written for tags and sessions. Empty, over-long, control-character
    /// and hidden-character values (the escape set, [`needs_escape`]: bidi
    /// controls, zero-width characters) are left out, so what is inserted into
    /// the filter is what is shown; nothing is added past [`MAX_VALUES`]. True
    /// when it was new.
    pub fn insert(&mut self, field: ValueField, value: &str) -> bool {
        let value = value.trim();
        if value.is_empty()
            || value.len() > MAX_VALUE_LEN
            || value.chars().any(|c| c.is_control() || needs_escape(c))
        {
            return false;
        }
        let set = &mut self.sets[field.index()];
        let value = if field == ValueField::Host {
            value.to_ascii_lowercase()
        } else {
            value.to_owned()
        };
        if set.len() >= MAX_VALUES || set.contains(&value) {
            return false;
        }
        set.insert(value)
    }

    /// How many values `field` has.
    #[must_use]
    pub fn len(&self, field: ValueField) -> usize {
        self.sets[field.index()].len()
    }

    /// Whether no value of any field is known.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sets.iter().all(BTreeSet::is_empty)
    }

    /// The values of `field` that start with `prefix` (ignoring ASCII case),
    /// then those that contain it, sorted within each group; at most `max`.
    #[must_use]
    pub fn matching(&self, field: ValueField, prefix: &str, max: usize) -> Vec<&str> {
        let prefix = prefix.to_ascii_lowercase();
        let set = &self.sets[field.index()];
        let lower = |v: &str| v.to_ascii_lowercase();
        let mut out: Vec<&str> = set
            .iter()
            .filter(|v| lower(v).starts_with(&prefix))
            .take(max)
            .map(String::as_str)
            .collect();
        if out.len() < max && !prefix.is_empty() {
            let rest = set
                .iter()
                .filter(|v| {
                    let v = lower(v);
                    !v.starts_with(&prefix) && v.contains(&prefix)
                })
                .take(max - out.len())
                .map(String::as_str);
            out.extend(rest);
        }
        out
    }
}

/// Values of tags and sessions (and more hosts) from the project's store.
///
/// The view store's rows carry hosts but not tags or sessions, and no
/// registry command lists distinct values yet; whoever starts the TUI with a
/// way to ask the store (in process, bn-1nb) sets one with
/// `App::with_filter_values`. Called on a worker thread, never the UI's.
pub trait ValueSource: Send + Sync {
    /// The distinct values of `field` in the project, at most `max`.
    ///
    /// # Errors
    ///
    /// The query's error, as text for the log.
    fn values(&self, field: ValueField, max: usize) -> Result<Vec<String>, String>;
}

/// What to offer at the cursor, and the bytes of the text it replaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completion {
    /// The bytes [`Completion::apply`] replaces.
    pub replace: Range<usize>,
    /// The candidates, best first.
    pub items: Vec<Candidate>,
    /// The value field being completed, if it is one (`host:` and so on):
    /// the filter bar asks its [`ValueSource`] for it.
    pub field: Option<ValueField>,
}

impl Completion {
    /// `text` with `candidate` in place of the replaced bytes, and the new
    /// cursor (a byte offset just after it).
    #[must_use]
    pub fn apply(&self, text: &str, candidate: &Candidate) -> (String, usize) {
        let start = self.replace.start.min(text.len());
        let end = self.replace.end.clamp(start, text.len());
        let mut out = String::with_capacity(text.len() + candidate.insert.len());
        out.push_str(&text[..start]);
        out.push_str(&candidate.insert);
        let cursor = out.len();
        out.push_str(&text[end..]);
        (out, cursor)
    }
}

const STATUS_VALUES: &[&str] = &["2xx", "3xx", "4xx", "5xx", ">=400"];
const METHOD_VALUES: &[&str] = &[
    "get", "post", "put", "patch", "delete", "head", "options", "connect", "trace",
];
const SCHEME_VALUES: &[&str] = &["http", "https"];

/// Bytes that end a term in the filter language's lexer.
const fn is_break(c: char) -> bool {
    c.is_whitespace() || c == '(' || c == ')'
}

/// What to offer at byte `cursor` of `text`, with `seen` for value fields.
///
/// `None` when there is nothing to offer (inside quotes, after a regular
/// expression, an unknown field, a value already complete). `forced` (Tab) also offers every field name at an empty word.
#[must_use]
pub fn complete(text: &str, cursor: usize, seen: &SeenValues, forced: bool) -> Option<Completion> {
    let mut cursor = cursor.min(text.len());
    while !text.is_char_boundary(cursor) {
        cursor -= 1;
    }
    let before = &text[..cursor];
    let start = before.rfind(is_break).map_or(0, |i| {
        i + before[i..].chars().next().map_or(1, char::len_utf8)
    });
    let mut word_start = start;
    // A leading `-` is negation, not part of the word.
    if text[word_start..cursor].starts_with('-') {
        word_start += 1;
    }
    let word = &text[word_start..cursor];
    if word.contains('"') || word.contains('~') {
        return None;
    }
    if let Some(colon) = word.find(':') {
        let name = &word[..colon];
        let value = &word[colon + 1..];
        let info = fields::lookup(name)?;
        let from = word_start + colon + 1;
        let (items, field) = values_for(info.kind, value, seen);
        if items.is_empty() && field.is_none() {
            return None;
        }
        // A value typed in full and the only match: nothing left to offer.
        if items.len() == 1 && items[0].label.eq_ignore_ascii_case(value) {
            return None;
        }
        return Some(Completion {
            replace: from..cursor,
            items,
            field,
        });
    }
    if word.is_empty() && !forced {
        return None;
    }
    if ["or", "and", "not"]
        .iter()
        .any(|k| k.eq_ignore_ascii_case(word))
        && !forced
    {
        return None;
    }
    let lower = word.to_ascii_lowercase();
    let items: Vec<Candidate> = fields::FIELDS
        .iter()
        .filter(|f| f.name.starts_with(&lower))
        .map(|f| Candidate::new(format!("{}:", f.name), format!("{}:", f.name)).detail(f.summary))
        .collect();
    (!items.is_empty()).then_some(Completion {
        replace: word_start..cursor,
        items,
        field: None,
    })
}

fn values_for(
    kind: FieldKind,
    typed: &str,
    seen: &SeenValues,
) -> (Vec<Candidate>, Option<ValueField>) {
    if let Some(field) = ValueField::of(kind) {
        let items = seen
            .matching(field, typed, MAX_SHOWN)
            .into_iter()
            .map(|v| Candidate::new(v, format!("{} ", quote(v))))
            .collect();
        return (items, Some(field));
    }
    let fixed: Vec<&str> = match kind {
        FieldKind::Is => fields::IS_FLAGS.iter().map(|(n, _)| *n).collect(),
        FieldKind::Has => fields::HAS_FLAGS.iter().map(|(n, _)| *n).collect(),
        FieldKind::State => fields::STATE_VALUES.iter().map(|(n, _)| *n).collect(),
        FieldKind::Proto => fields::PROTO_VALUES.iter().map(|(n, _)| *n).collect(),
        // bn-272e: `noise:` values.
        FieldKind::Noise => fields::NOISE_VALUES.iter().map(|(n, _)| *n).collect(),
        FieldKind::In => vec![fields::IN_SCOPE],
        FieldKind::Status => STATUS_VALUES.to_vec(),
        FieldKind::Method => METHOD_VALUES.to_vec(),
        FieldKind::Scheme => SCHEME_VALUES.to_vec(),
        _ => Vec::new(),
    };
    let typed = typed.to_ascii_lowercase();
    let items = fixed
        .into_iter()
        .filter(|v| v.starts_with(&typed))
        .map(|v| Candidate::new(v, format!("{v} ")))
        .collect();
    (items, None)
}

/// Most values offered for a value field.
const MAX_SHOWN: usize = 64;

/// `value` as one filter word: quoted when it has a space, a quote or a
/// parenthesis in it.
#[must_use]
pub fn quote(value: &str) -> String {
    if value.chars().any(|c| is_break(c) || c == '"' || c == '\\') {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('"');
        for c in value.chars() {
            if c == '"' || c == '\\' {
                out.push('\\');
            }
            out.push(c);
        }
        out.push('"');
        out
    } else {
        value.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen() -> SeenValues {
        let mut s = SeenValues::default();
        for h in [
            "api.example.com",
            "example.com",
            "cdn.example.net",
            "API.example.com",
        ] {
            s.insert(ValueField::Host, h);
        }
        s.insert(ValueField::Tag, "todo");
        s.insert(ValueField::Tag, "two words");
        s
    }

    fn labels(c: &Completion) -> Vec<&str> {
        c.items.iter().map(|i| i.label.as_str()).collect()
    }

    #[test]
    fn a_bare_word_offers_field_names() {
        let c = complete("sta", 3, &seen(), false).expect("fields");
        assert_eq!(labels(&c), ["status:", "state:"]);
        assert_eq!(c.replace, 0..3);
        assert_eq!(c.apply("sta", &c.items[0]), ("status:".into(), 7));
        assert!(complete("", 0, &seen(), false).is_none());
        assert_eq!(
            complete("", 0, &seen(), true).map(|c| c.items.len()),
            Some(fields::FIELDS.len())
        );
        assert!(complete("zzz", 3, &seen(), false).is_none());
    }

    #[test]
    fn host_offers_hosts_seen_prefix_first_then_containing() {
        let c = complete("status:5xx host:ex", 18, &seen(), false).expect("hosts");
        assert_eq!(c.field, Some(ValueField::Host));
        assert_eq!(
            labels(&c),
            ["example.com", "api.example.com", "cdn.example.net"]
        );
        let (text, cursor) = c.apply("status:5xx host:ex", &c.items[1]);
        assert_eq!(text, "status:5xx host:api.example.com ");
        assert_eq!(cursor, text.len());
    }

    #[test]
    fn negation_parens_and_quoting() {
        let c = complete("(-hos", 5, &seen(), false).expect("fields");
        assert_eq!(labels(&c), ["host:"]);
        assert_eq!(c.apply("(-hos", &c.items[0]).0, "(-host:");
        let c = complete("tag:tw", 6, &seen(), false).expect("tags");
        assert_eq!(c.apply("tag:tw", &c.items[0]).0, "tag:\"two words\" ");
        assert!(complete("\"sta", 4, &seen(), false).is_none());
        assert!(complete("body~/sta", 9, &seen(), false).is_none());
    }

    #[test]
    fn fixed_values_and_finished_values() {
        let c = complete("is:re", 5, &seen(), false).expect("is");
        assert_eq!(labels(&c), ["replay", "refused"]);
        assert!(complete("is:replay", 9, &seen(), false).is_none());
        assert!(complete("bogus:x", 7, &seen(), false).is_none());
    }

    #[test]
    fn seen_values_are_bounded_and_clean() {
        let mut s = SeenValues::default();
        assert!(!s.insert(ValueField::Host, ""));
        assert!(!s.insert(ValueField::Host, "a\u{1b}[2J"));
        assert!(!s.insert(ValueField::Host, &"a".repeat(MAX_VALUE_LEN + 1)));
        for i in 0..MAX_VALUES + 10 {
            s.insert(ValueField::Host, &format!("h{i}.test"));
        }
        assert_eq!(s.len(ValueField::Host), MAX_VALUES);
        assert!(!s.insert(ValueField::Host, "H0.TEST"), "hosts fold case");
    }

    #[test]
    fn the_popover_moves_and_wraps() {
        let mut p = Popover::new(vec![Candidate::new("a", "a"), Candidate::new("b", "b")]);
        p.next();
        assert_eq!(p.selected().map(|c| c.label.as_str()), Some("b"));
        p.next();
        assert_eq!(p.selected_index(), 0);
        p.prev();
        assert_eq!(p.selected_index(), 1);
    }

    /// bn-y6tby: a value that would be inserted into the filter is one that
    /// is shown as it is: a hidden or reordering character leaves it out.
    #[test]
    fn hidden_characters_keep_a_value_out() {
        let mut s = SeenValues::default();
        assert!(s.insert(ValueField::Host, "日本語.test"));
        assert!(!s.insert(ValueField::Host, "evil\u{202e}rtl.test"));
        assert!(!s.insert(ValueField::Host, "zero\u{200b}width.test"));
        assert!(!s.insert(ValueField::Host, "tab\there.test"));
        assert_eq!(s.len(ValueField::Host), 1);
    }
}
