//! Parse errors that point at the token and suggest the nearest field name.
//!
//! Owner: bn-ely.
//!
//! A [`ParseError`] is a typed [`ErrorKind`] and a byte [`Span`]. It has three
//! forms for three readers:
//!
//! * `Display` is one line without position, for logs.
//! * [`ParseError::render`] is the text a person sees: the message, the filter
//!   line, a caret line under the token, and a `help:` line.
//! * [`ParseError::report`] is the same content as data for `--json`.

use std::fmt::Write as _;

use serde::Serialize;

use super::ast::Span;
use super::fields;

/// What went wrong.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErrorKind {
    /// The filter text is longer than the limit.
    #[error("the filter is {len} bytes long; the limit is {max}")]
    TooLong {
        /// Length of the text.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// Parentheses and `not` are nested too deeply.
    #[error("the filter is nested more than {max} levels deep")]
    TooDeep {
        /// The limit.
        max: usize,
    },
    /// A `"` with no closing `"`.
    #[error("this quote is never closed")]
    UnterminatedQuote,
    /// A `/` regex with no closing `/`.
    #[error("this regular expression is never closed")]
    UnterminatedRegex,
    /// Letters after the closing `/` of a regex that are not a known flag.
    #[error("unknown regular expression flag `{flags}`")]
    UnknownRegexFlag {
        /// What followed the slash.
        flags: String,
    },
    /// A `name:` that is not in the field table.
    #[error("unknown field `{name}`")]
    UnknownField {
        /// The name as written.
        name: String,
        /// The nearest field name, if one is close.
        suggestion: Option<String>,
    },
    /// A field with nothing after the separator.
    #[error("`{field}{sep}` needs a value")]
    MissingValue {
        /// The field name.
        field: String,
        /// The separator, `:` or `~`.
        sep: char,
    },
    /// A token that cannot start or continue a term here.
    #[error("expected {expected}, found {found}")]
    Expected {
        /// What would have been accepted.
        expected: &'static str,
        /// What was there (`` `)` ``, `end of the filter`).
        found: String,
    },
    /// A `)` with no `(`.
    #[error("this `)` has no matching `(`")]
    UnmatchedClose,
    /// A `(` with no `)`.
    #[error("this `(` is never closed")]
    UnclosedParen,
    /// A value the field does not take.
    #[error("`{value}` is not a valid value for `{field}`: expected {expected}")]
    InvalidValue {
        /// The field name.
        field: String,
        /// The value as written.
        value: String,
        /// What a valid value looks like.
        expected: String,
        /// The nearest valid value, for fields with a fixed set.
        suggestion: Option<String>,
    },
    /// `field~/re/` on a field that does not take regular expressions.
    #[error("`{field}` does not take a regular expression")]
    RegexNotAllowed {
        /// The field name.
        field: String,
    },
    /// The regular expression does not compile.
    #[error("invalid regular expression: {message}")]
    InvalidRegex {
        /// The `regex` crate's reason, one line.
        message: String,
    },
    /// The regular expression is longer or compiles larger than the limits.
    #[error("the regular expression is too large (limit {max} bytes of pattern)")]
    RegexTooLarge {
        /// The pattern length limit.
        max: usize,
    },
}

impl ErrorKind {
    /// A stable machine-readable name for the kind.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::TooLong { .. } => "too_long",
            Self::TooDeep { .. } => "too_deep",
            Self::UnterminatedQuote => "unterminated_quote",
            Self::UnterminatedRegex => "unterminated_regex",
            Self::UnknownRegexFlag { .. } => "unknown_regex_flag",
            Self::UnknownField { .. } => "unknown_field",
            Self::MissingValue { .. } => "missing_value",
            Self::Expected { .. } => "expected",
            Self::UnmatchedClose => "unmatched_close",
            Self::UnclosedParen => "unclosed_paren",
            Self::InvalidValue { .. } => "invalid_value",
            Self::RegexNotAllowed { .. } => "regex_not_allowed",
            Self::InvalidRegex { .. } => "invalid_regex",
            Self::RegexTooLarge { .. } => "regex_too_large",
        }
    }

    /// The nearest valid name or value, when the kind has one.
    #[must_use]
    pub fn suggestion(&self) -> Option<&str> {
        match self {
            Self::UnknownField { suggestion, .. } | Self::InvalidValue { suggestion, .. } => {
                suggestion.as_deref()
            }
            _ => None,
        }
    }

    /// What would have been accepted, when the kind says.
    #[must_use]
    pub fn expected(&self) -> Option<String> {
        match self {
            Self::Expected { expected, .. } => Some((*expected).to_owned()),
            Self::InvalidValue { expected, .. } => Some(expected.clone()),
            Self::UnknownField { .. } => Some(fields::field_names().collect::<Vec<_>>().join(", ")),
            _ => None,
        }
    }

    /// A line of advice for the person, or `None`.
    #[must_use]
    pub fn help(&self) -> Option<String> {
        match self {
            Self::UnknownField { name, suggestion } => Some(suggestion.as_ref().map_or_else(
                || {
                    format!(
                        "fields are: {}. To search for the text `{name}:...`, put it in quotes",
                        fields::field_names().collect::<Vec<_>>().join(", ")
                    )
                },
                |s| format!("did you mean `{s}`? To search for the text itself, put it in quotes"),
            )),
            Self::InvalidValue {
                suggestion: Some(s),
                ..
            } => Some(format!("did you mean `{s}`?")),
            Self::MissingValue { field, sep } => {
                let example = fields::lookup(field).map_or("value", |f| f.example);
                Some(if *sep == '~' {
                    format!("write a regular expression between slashes, like `{field}~/{example}/`")
                } else {
                    format!("write the value right after the colon, like `{field}:{example}`")
                })
            }
            Self::Expected { .. } => Some(
                "to search for the word `or`, `and` or `not`, put it in quotes".to_owned(),
            ),
            Self::UnterminatedQuote => Some("add a closing `\"`".to_owned()),
            Self::UnterminatedRegex => Some("add a closing `/`".to_owned()),
            Self::UnknownRegexFlag { .. } => Some("the only flag is `i` (ignore case)".to_owned()),
            Self::UnmatchedClose => Some("remove it, or add a `(` before it".to_owned()),
            Self::UnclosedParen => Some("add a `)` at the end".to_owned()),
            Self::RegexNotAllowed { .. } => Some(
                "use `field:glob` here; regular expressions work on host, path, url, type and body fields"
                    .to_owned(),
            ),
            _ => None,
        }
    }
}

/// A parse error and the bytes it points at.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind}")]
pub struct ParseError {
    /// What went wrong.
    pub kind: ErrorKind,
    /// The offending bytes of the filter. Empty (`start == end`) at the end
    /// of the text when something is missing there.
    pub span: Span,
}

impl ParseError {
    /// An error of `kind` at `span`.
    #[must_use]
    pub const fn new(kind: ErrorKind, span: Span) -> Self {
        Self { kind, span }
    }

    /// The message, the filter line, a caret line under the token and the
    /// help line, ready to print. `source` is the text that was parsed.
    #[must_use]
    pub fn render(&self, source: &str) -> String {
        let loc = locate(source, self.span);
        let mut out = format!("error: {}\n", self.kind);
        let gutter = loc.line_no.to_string();
        let pad = " ".repeat(gutter.len());
        let _ = writeln!(out, "{pad} |");
        let _ = writeln!(out, "{gutter} | {}", loc.line_text);
        let _ = writeln!(
            out,
            "{pad} | {}{}",
            " ".repeat(loc.column - 1),
            "^".repeat(loc.width)
        );
        if let Some(help) = self.kind.help() {
            let _ = writeln!(out, "{pad} = help: {help}");
        }
        out
    }

    /// The structured form, for `--json`.
    #[must_use]
    pub fn report(&self, source: &str) -> ErrorReport {
        let loc = locate(source, self.span);
        ErrorReport {
            code: self.kind.code(),
            message: self.kind.to_string(),
            span: SpanReport {
                start: self.span.start,
                end: self.span.end,
            },
            line: loc.line_no,
            column: loc.column,
            text: self.span.slice(source).to_owned(),
            expected: self.kind.expected(),
            suggestion: self.kind.suggestion().map(str::to_owned),
            help: self.kind.help(),
        }
    }
}

/// The structured form of a [`ParseError`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ErrorReport {
    /// [`ErrorKind::code`].
    pub code: &'static str,
    /// The one-line message.
    pub message: String,
    /// Byte range of the offending token.
    pub span: SpanReport,
    /// 1-based line of the token's start.
    pub line: usize,
    /// 1-based column, in characters, of the token's start.
    pub column: usize,
    /// The offending text.
    pub text: String,
    /// What would have been accepted.
    pub expected: Option<String>,
    /// The nearest valid name or value.
    pub suggestion: Option<String>,
    /// Advice for the person.
    pub help: Option<String>,
}

/// A byte range in JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SpanReport {
    /// First byte.
    pub start: usize,
    /// One past the last byte.
    pub end: usize,
}

struct Location {
    line_no: usize,
    line_text: String,
    /// 1-based, in characters.
    column: usize,
    /// At least 1, in characters, clipped to the line.
    width: usize,
}

/// Find the line a span starts on, with the carets' column and width in
/// characters. Control characters are shown as spaces so the carets line up.
fn locate(source: &str, span: Span) -> Location {
    let mut start = span.start.min(source.len());
    while !source.is_char_boundary(start) {
        start -= 1;
    }
    let line_start = source[..start].rfind('\n').map_or(0, |i| i + 1);
    let line_end = source[start..]
        .find('\n')
        .map_or(source.len(), |i| start + i);
    let mut end = span.end.clamp(start, line_end);
    while !source.is_char_boundary(end) {
        end -= 1;
    }
    let show = |c: char| if c.is_control() { ' ' } else { c };
    Location {
        line_no: source[..line_start].matches('\n').count() + 1,
        line_text: source[line_start..line_end].chars().map(show).collect(),
        column: source[line_start..start].chars().count() + 1,
        width: source[start..end].chars().count().max(1),
    }
}

/// The candidate closest to `name` by edit distance, if it is a likely typo.
///
/// Close means within 1 edit for names up to 4 characters, otherwise up to a
/// third of the length (at least 2). A candidate that starts with `name`, or
/// that `name` starts with, also counts. Ties go to the earlier candidate.
#[must_use]
pub fn nearest<'a>(name: &str, candidates: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    let name: Vec<char> = name.chars().take(MAX_COMPARED).collect();
    if name.is_empty() {
        return None;
    }
    let limit = if name.len() <= 4 {
        1
    } else {
        (name.len() / 3).max(2)
    };
    let mut best: Option<(usize, &str)> = None;
    for cand in candidates {
        let chars: Vec<char> = cand.to_lowercase().chars().collect();
        let lowered: Vec<char> = name.iter().flat_map(|c| c.to_lowercase()).collect();
        let mut d = distance(&lowered, &chars);
        if name.len() >= 2 && (chars.starts_with(&lowered) || lowered.starts_with(&chars)) {
            d = d.min(1);
        }
        if d <= limit && best.is_none_or(|(b, _)| d < b) {
            best = Some((d, cand));
        }
    }
    best.map(|(_, c)| c)
}

const MAX_COMPARED: usize = 64;

/// Optimal string alignment distance (Levenshtein plus adjacent swaps).
fn distance(a: &[char], b: &[char]) -> usize {
    let mut prev2: Vec<usize> = vec![0; b.len() + 1];
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            let mut d = (prev[j] + cost).min(prev[j + 1] + 1).min(cur[j] + 1);
            if i > 0 && j > 0 && *ca == b[j - 1] && a[i - 1] == *cb {
                d = d.min(prev2[j - 1] + 1);
            }
            cur.push(d);
        }
        prev2 = std::mem::replace(&mut prev, cur);
    }
    prev[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_field() {
        let names = || fields::field_names();
        assert_eq!(nearest("hots", names()), Some("host"));
        assert_eq!(nearest("stauts", names()), Some("status"));
        assert_eq!(nearest("meth", names()), Some("method"));
        assert_eq!(nearest("Host", names()), Some("host"));
        assert_eq!(nearest("req.hedaer", names()), Some("req.header"));
        assert_eq!(nearest("zzzzzz", names()), None);
        assert_eq!(nearest("", names()), None);
    }

    #[test]
    fn caret_lines_up_with_multibyte_text() {
        let src = "é host:x hots:y";
        let err = ParseError::new(
            ErrorKind::UnknownField {
                name: "hots".into(),
                suggestion: Some("host".into()),
            },
            Span::new(10, 14),
        );
        let text = err.render(src);
        assert!(text.contains("1 | é host:x hots:y\n"), "{text}");
        assert!(text.contains("  |          ^^^^\n"), "{text}");
        assert!(text.contains("did you mean `host`?"));
    }
}
