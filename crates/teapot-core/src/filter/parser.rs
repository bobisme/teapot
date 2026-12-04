//! Parser: implicit AND, `or`, `not`, parentheses.
//!
//! Owner: bn-ely. Fuzz target: `crates/teapot-core/fuzz/fuzz_targets/filter_parse.rs`.
//!
//! Grammar, loosest binding first:
//!
//! ```text
//! or    = and { "or" and }
//! and   = unary { ["and"] unary }       a space between terms is AND
//! unary = ("not" | "-") unary | "(" or ")" | term
//! term  = word | field ":" value | field "~" "/" regex "/" ["i"]
//! ```
//!
//! `or`, `and` and `not` are operators when written bare, in any case, and
//! words when quoted. Parsing never panics and is bounded: the input is at most
//! [`MAX_FILTER_LEN`](super::lexer::MAX_FILTER_LEN) bytes, nesting is at most [`MAX_DEPTH`], and a regular
//! expression is at most [`MAX_REGEX_LEN`] bytes and compiles within
//! [`REGEX_SIZE_LIMIT`].

use regex::RegexBuilder;

use super::ast::{
    BodyTerm, BodyTest, Expr, ExprKind, Filter, HeaderTerm, Pattern, RegexTest, Side, SizeTerm,
    Span, StrField, StrTerm, StrTest, Term, TextTerm,
};
use super::error::{ErrorKind, ParseError, nearest};
use super::fields::{self, FieldInfo, FieldKind};
use super::lexer::{Sep, Token, TokenKind, lex};

/// Deepest nesting of parentheses and `not` the parser accepts.
pub const MAX_DEPTH: usize = 32;
/// Longest regular expression, in bytes of pattern.
pub const MAX_REGEX_LEN: usize = 1024;
/// Limit on the compiled size of a regular expression, in bytes. The same
/// limit bounds the lazy DFA when the expression runs.
pub const REGEX_SIZE_LIMIT: usize = 256 * 1024;
/// Limit on the regex parser's nesting.
const REGEX_NEST_LIMIT: u32 = 32;

impl Filter {
    /// Parse filter text.
    ///
    /// # Errors
    ///
    /// [`ParseError`] for the first problem found; see [`ErrorKind`].
    pub fn parse(source: &str) -> Result<Self, ParseError> {
        parse(source)
    }
}

/// Parse filter text. An empty or blank filter parses to a [`Filter`] with no
/// root, which matches every flow.
///
/// # Errors
///
/// [`ParseError`] for the first problem found; see [`ErrorKind`].
pub fn parse(source: &str) -> Result<Filter, ParseError> {
    let tokens = lex(source)?;
    let mut p = Parser {
        tokens,
        pos: 0,
        end: source.len(),
    };
    let root = if p.tokens.is_empty() {
        None
    } else {
        let expr = p.or(0)?;
        if let Some(tok) = p.peek() {
            // Only a stray `)` can stop the top level before the end.
            debug_assert!(matches!(tok.kind, TokenKind::RParen));
            return Err(ParseError::new(ErrorKind::UnmatchedClose, tok.span));
        }
        Some(expr)
    };
    Ok(Filter {
        source: source.to_owned(),
        root,
    })
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    end: usize,
}

/// The operator a bare word stands for.
#[derive(PartialEq, Eq)]
enum Keyword {
    Or,
    And,
    Not,
}

fn keyword(tok: &Token) -> Option<Keyword> {
    match &tok.kind {
        TokenKind::Word {
            text,
            quoted: false,
        } => {
            if text.eq_ignore_ascii_case("or") {
                Some(Keyword::Or)
            } else if text.eq_ignore_ascii_case("and") {
                Some(Keyword::And)
            } else if text.eq_ignore_ascii_case("not") {
                Some(Keyword::Not)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn describe(tok: Option<&Token>, source_len: usize) -> (String, Span) {
    tok.map_or_else(
        || {
            (
                "the end of the filter".to_owned(),
                Span::new(source_len, source_len),
            )
        },
        |t| {
            let what = match &t.kind {
                TokenKind::LParen => "`(`".to_owned(),
                TokenKind::RParen => "`)`".to_owned(),
                TokenKind::Minus => "`-`".to_owned(),
                TokenKind::Word { text, .. } => format!("`{}`", clip(text)),
                TokenKind::Field { name, sep } => format!("`{name}{}`", sep.as_char()),
                TokenKind::Regex { .. } => "a regular expression".to_owned(),
            };
            (what, t.span)
        },
    )
}

/// Keep error messages short when the offending word is long.
///
/// bn-13yf: a long word that could hide a credential is withheld whole,
/// never cut ([`crate::redact::cut_for_message`]): the cut would split it
/// from what marks it for the record (user information from its `@`).
fn clip(s: &str) -> String {
    crate::redact::cut_for_message(s, 40)
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        let tok = self.tokens.get(self.pos).cloned();
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn expected_term(&self) -> ParseError {
        let (found, span) = describe(self.peek(), self.end);
        ParseError::new(
            ErrorKind::Expected {
                expected: "a word, `field:value`, `not` or `(`",
                found,
            },
            span,
        )
    }

    const fn check_depth(depth: usize, span: Span) -> Result<(), ParseError> {
        if depth > MAX_DEPTH {
            Err(ParseError::new(ErrorKind::TooDeep { max: MAX_DEPTH }, span))
        } else {
            Ok(())
        }
    }

    /// `and { "or" and }`
    fn or(&mut self, depth: usize) -> Result<Expr, ParseError> {
        let first = self.and(depth)?;
        if !self.peek().is_some_and(|t| keyword(t) == Some(Keyword::Or)) {
            return Ok(first);
        }
        let mut span = first.span;
        let mut items = vec![first];
        while self.peek().is_some_and(|t| keyword(t) == Some(Keyword::Or)) {
            self.pos += 1;
            let rhs = self.and(depth)?;
            span = span.to(rhs.span);
            items.push(rhs);
        }
        Ok(Expr {
            span,
            kind: ExprKind::Or(items),
        })
    }

    /// `unary { ["and"] unary }`
    fn and(&mut self, depth: usize) -> Result<Expr, ParseError> {
        let first = self.unary(depth)?;
        let mut span = first.span;
        let mut items = vec![first];
        loop {
            match self.peek() {
                None => break,
                Some(t) if matches!(t.kind, TokenKind::RParen) => break,
                Some(t) => match keyword(t) {
                    Some(Keyword::Or) => break,
                    Some(Keyword::And) => self.pos += 1,
                    _ => {}
                },
            }
            let rhs = self.unary(depth)?;
            span = span.to(rhs.span);
            items.push(rhs);
        }
        if items.len() == 1 {
            return Ok(items.remove(0));
        }
        Ok(Expr {
            span,
            kind: ExprKind::And(items),
        })
    }

    /// `("not" | "-") unary | "(" or ")" | term`
    fn unary(&mut self, depth: usize) -> Result<Expr, ParseError> {
        let Some(tok) = self.peek().cloned() else {
            return Err(self.expected_term());
        };
        let negation = matches!(tok.kind, TokenKind::Minus) || keyword(&tok) == Some(Keyword::Not);
        if negation {
            Self::check_depth(depth + 1, tok.span)?;
            self.pos += 1;
            let operand = self.unary(depth + 1)?;
            return Ok(Expr {
                span: tok.span.to(operand.span),
                kind: ExprKind::Not(Box::new(operand)),
            });
        }
        match tok.kind {
            TokenKind::LParen => {
                Self::check_depth(depth + 1, tok.span)?;
                self.pos += 1;
                let mut inner = self.or(depth + 1)?;
                match self.next() {
                    Some(close) if matches!(close.kind, TokenKind::RParen) => {
                        inner.span = tok.span.to(close.span);
                        Ok(inner)
                    }
                    _ => Err(ParseError::new(ErrorKind::UnclosedParen, tok.span)),
                }
            }
            TokenKind::Word { .. } if keyword(&tok).is_some() => Err(self.expected_term()),
            TokenKind::Word { text, quoted } => {
                self.pos += 1;
                Ok(term_expr(
                    tok.span,
                    Term::Text(TextTerm {
                        text,
                        phrase: quoted,
                    }),
                ))
            }
            TokenKind::Field { name, sep } => {
                self.pos += 1;
                let value = self.adjacent_value(tok.span);
                let term = build_field_term(&name, sep, tok.span, value)?;
                let end = self.pos.checked_sub(1).and_then(|i| self.tokens.get(i));
                let span = end.map_or(tok.span, |t| tok.span.to(t.span));
                Ok(term_expr(span, term))
            }
            // A regex token only follows a field token, which consumes it.
            TokenKind::RParen | TokenKind::Regex { .. } | TokenKind::Minus => {
                Err(self.expected_term())
            }
        }
    }

    /// Take the value token that follows a field with no gap, if any.
    fn adjacent_value(&mut self, field: Span) -> Option<Token> {
        let tok = self.peek()?;
        let is_value = matches!(tok.kind, TokenKind::Word { .. } | TokenKind::Regex { .. });
        if is_value && tok.span.start == field.end {
            self.next()
        } else {
            None
        }
    }
}

const fn term_expr(span: Span, term: Term) -> Expr {
    Expr {
        span,
        kind: ExprKind::Term(term),
    }
}

/// Build the term for `name sep value`.
fn build_field_term(
    name: &str,
    sep: Sep,
    field_span: Span,
    value: Option<Token>,
) -> Result<Term, ParseError> {
    // The name is everything before the one-byte separator.
    let name_span = Span::new(field_span.start, field_span.end.saturating_sub(1));
    let Some(info) = fields::lookup(name) else {
        let suggestion = nearest(name, fields::field_names()).map(str::to_owned);
        return Err(ParseError::new(
            ErrorKind::UnknownField {
                name: name.to_owned(),
                suggestion,
            },
            name_span,
        ));
    };
    let Some(value) = value else {
        return Err(ParseError::new(
            ErrorKind::MissingValue {
                field: info.name.to_owned(),
                sep: sep.as_char(),
            },
            field_span,
        ));
    };
    match value.kind {
        TokenKind::Regex {
            pattern,
            case_insensitive,
        } => regex_term(info, &pattern, case_insensitive, value.span),
        TokenKind::Word { text, .. } => {
            if sep == Sep::Tilde {
                return Err(ParseError::new(
                    ErrorKind::InvalidValue {
                        field: info.name.to_owned(),
                        value: clip(&text),
                        expected: "a regular expression between slashes, like /re/".to_owned(),
                        suggestion: None,
                    },
                    value.span,
                ));
            }
            word_term(info, text, value.span)
        }
        _ => Err(ParseError::new(
            ErrorKind::MissingValue {
                field: info.name.to_owned(),
                sep: sep.as_char(),
            },
            field_span,
        )),
    }
}

const fn str_field(kind: FieldKind) -> Option<StrField> {
    match kind {
        FieldKind::Url => Some(StrField::Url),
        FieldKind::Scheme => Some(StrField::Scheme),
        FieldKind::Host => Some(StrField::Host),
        FieldKind::Path => Some(StrField::Path),
        FieldKind::ContentType => Some(StrField::ContentType),
        _ => None,
    }
}

fn compile_regex(
    pattern: &str,
    case_insensitive: bool,
    span: Span,
) -> Result<RegexTest, ParseError> {
    if pattern.len() > MAX_REGEX_LEN {
        return Err(ParseError::new(
            ErrorKind::RegexTooLarge { max: MAX_REGEX_LEN },
            span,
        ));
    }
    let built = RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .nest_limit(REGEX_NEST_LIMIT)
        .build();
    match built {
        Ok(regex) => Ok(RegexTest {
            source: pattern.to_owned(),
            case_insensitive,
            regex,
        }),
        Err(regex::Error::CompiledTooBig(_)) => Err(ParseError::new(
            ErrorKind::RegexTooLarge { max: MAX_REGEX_LEN },
            span,
        )),
        Err(e) => {
            let full = e.to_string();
            let message = full
                .lines()
                .find_map(|l| l.trim().strip_prefix("error:"))
                .map_or_else(|| full.trim().to_owned(), |m| m.trim().to_owned());
            Err(ParseError::new(ErrorKind::InvalidRegex { message }, span))
        }
    }
}

fn regex_term(
    info: &'static FieldInfo,
    pattern: &str,
    case_insensitive: bool,
    span: Span,
) -> Result<Term, ParseError> {
    if !info.regex {
        return Err(ParseError::new(
            ErrorKind::RegexNotAllowed {
                field: info.name.to_owned(),
            },
            span,
        ));
    }
    let re = compile_regex(pattern, case_insensitive, span)?;
    if let FieldKind::Body(side) = info.kind {
        return Ok(Term::Body(BodyTerm {
            side,
            test: BodyTest::Regex(re),
        }));
    }
    str_field(info.kind).map_or_else(
        || {
            Err(ParseError::new(
                ErrorKind::RegexNotAllowed {
                    field: info.name.to_owned(),
                },
                span,
            ))
        },
        |field| {
            Ok(Term::Str(StrTerm {
                field,
                test: StrTest::Regex(re),
            }))
        },
    )
}

fn invalid(info: &FieldInfo, value: &str, expected: impl Into<String>, span: Span) -> ParseError {
    invalid_with(info, value, expected, None, span)
}

fn invalid_with(
    info: &FieldInfo,
    value: &str,
    expected: impl Into<String>,
    suggestion: Option<String>,
    span: Span,
) -> ParseError {
    ParseError::new(
        ErrorKind::InvalidValue {
            field: info.name.to_owned(),
            value: clip(value),
            expected: expected.into(),
            suggestion,
        },
        span,
    )
}

/// A value out of a fixed set (`is:`, `has:`, `in:`).
fn pick<T: Copy>(
    info: &FieldInfo,
    text: &str,
    set: &[(&str, T)],
    span: Span,
) -> Result<T, ParseError> {
    if let Some((_, v)) = set.iter().find(|(n, _)| n.eq_ignore_ascii_case(text)) {
        return Ok(*v);
    }
    let names: Vec<&str> = set.iter().map(|(n, _)| *n).collect();
    let suggestion = nearest(text, names.iter().copied()).map(str::to_owned);
    Err(invalid_with(
        info,
        text,
        format!("one of {}", names.join(", ")),
        suggestion,
        span,
    ))
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c)
}

fn word_term(info: &'static FieldInfo, text: String, span: Span) -> Result<Term, ParseError> {
    let value_error = |e: fields::ValueError| invalid(info, &text, e.expected, span);
    Ok(match info.kind {
        FieldKind::Url
        | FieldKind::Scheme
        | FieldKind::Host
        | FieldKind::Path
        | FieldKind::ContentType => {
            let field = str_field(info.kind).unwrap_or(StrField::Url);
            Term::Str(StrTerm {
                field,
                test: StrTest::Glob(Pattern::new(text)),
            })
        }
        FieldKind::Method => {
            if text.is_empty() || !text.chars().all(is_token_char) {
                return Err(invalid(
                    info,
                    &text,
                    "a request method such as get or post",
                    span,
                ));
            }
            Term::Method(text.to_ascii_uppercase())
        }
        FieldKind::Port => Term::Port(fields::parse_port(&text).map_err(value_error)?),
        FieldKind::Status => Term::Status(fields::parse_status(&text).map_err(value_error)?),
        FieldKind::Size(side) => Term::Size(SizeTerm {
            side,
            cmp: fields::parse_size(&text).map_err(value_error)?,
        }),
        FieldKind::Time => Term::Time(fields::parse_duration(&text).map_err(value_error)?),
        FieldKind::Header(side) => header_term(info, side, &text, span)?,
        FieldKind::Body(side) => Term::Body(BodyTerm {
            side,
            test: BodyTest::Contains(text),
        }),
        FieldKind::Is => Term::Is(pick(info, &text, fields::IS_FLAGS, span)?),
        FieldKind::Has => Term::Has(pick(info, &text, fields::HAS_FLAGS, span)?),
        FieldKind::State => Term::State(pick(info, &text, fields::STATE_VALUES, span)?),
        FieldKind::Proto => Term::Proto(pick(info, &text, fields::PROTO_VALUES, span)?),
        FieldKind::Noise => Term::Noise(pick(info, &text, fields::NOISE_VALUES, span)?),
        FieldKind::Tag => Term::Tag(Pattern::new(text)),
        FieldKind::Session => Term::Session(Pattern::new(text)),
        FieldKind::In => {
            pick(info, &text, &[(fields::IN_SCOPE, ())], span)?;
            Term::InScope
        }
        FieldKind::Graphql => Term::Graphql(Pattern::new(text)),
        FieldKind::Shape => {
            if !fields::is_shape_key(&text) {
                return Err(invalid(
                    info,
                    &text,
                    "a shape key such as s1- and 32 lower-case hex digits (from `sitemap show`)",
                    span,
                ));
            }
            Term::Shape(text)
        }
    })
}

fn header_term(info: &FieldInfo, side: Side, text: &str, span: Span) -> Result<Term, ParseError> {
    let (name, value) = match text.split_once('=') {
        Some((n, v)) => (n, (!v.is_empty()).then(|| v.to_owned())),
        None => (text, None),
    };
    if name.is_empty() || !name.chars().all(is_token_char) {
        return Err(invalid(
            info,
            text,
            "a header name, or name=text to match part of its value",
            span,
        ));
    }
    Ok(Term::Header(HeaderTerm {
        side,
        name: name.to_ascii_lowercase(),
        value,
    }))
}

#[cfg(test)]
mod tests;
