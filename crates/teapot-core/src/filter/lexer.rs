//! Tokens: bare words, `field:value`, quoted phrases, `body~/re/`, operators,
//! parentheses, leading `-`.
//!
//! Owner: bn-ely.
//!
//! The lexer is whitespace and parenthesis driven, like a search box:
//!
//! * `(`, `)` and a `-` that starts a term are tokens of their own.
//! * `name:` or `name~` at the start of a term, where `name` looks like a
//!   field name, is a [`TokenKind::Field`]. The value that follows with no gap
//!   is a [`TokenKind::Word`] or, after `~/`, a [`TokenKind::Regex`].
//! * Anything else is a [`TokenKind::Word`]. Double quotes group characters
//!   (`"stack trace"`) and may appear inside a word (`a"b c"d`); inside quotes
//!   `\"` and `\\` are escapes and every other backslash is kept.
//! * `scheme://` text is a plain word, so a pasted URL is searched, not
//!   rejected as an unknown field `http`.

use super::ast::Span;
use super::error::{ErrorKind, ParseError};

/// Longest filter text the parser accepts, in bytes.
pub const MAX_FILTER_LEN: usize = 16 * 1024;

/// The separator after a field name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sep {
    /// `field:value`.
    Colon,
    /// `field~/regex/`.
    Tilde,
}

impl Sep {
    /// The separator character.
    #[must_use]
    pub const fn as_char(self) -> char {
        match self {
            Self::Colon => ':',
            Self::Tilde => '~',
        }
    }
}

/// What a token is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    /// `(`
    LParen,
    /// `)`
    RParen,
    /// A `-` that starts a term: negation.
    Minus,
    /// A word, bare or quoted, or a field value.
    Word {
        /// The text, with quotes and escapes resolved.
        text: String,
        /// True when any part was quoted. A quoted `or` is a search word,
        /// not an operator.
        quoted: bool,
    },
    /// `name:` or `name~`. The span covers the name and the separator.
    Field {
        /// The name, lower-cased.
        name: String,
        /// The separator.
        sep: Sep,
    },
    /// A `/pattern/` or `/pattern/i`, only after `name~`.
    Regex {
        /// The text between the slashes, escapes untouched.
        pattern: String,
        /// True for the `i` flag.
        case_insensitive: bool,
    },
}

/// A token and where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    /// What it is.
    pub kind: TokenKind,
    /// Its bytes in the source.
    pub span: Span,
}

/// Split filter text into tokens.
///
/// # Errors
///
/// [`ErrorKind::TooLong`], [`ErrorKind::UnterminatedQuote`],
/// [`ErrorKind::UnterminatedRegex`] or [`ErrorKind::UnknownRegexFlag`].
pub fn lex(src: &str) -> Result<Vec<Token>, ParseError> {
    if src.len() > MAX_FILTER_LEN {
        return Err(ParseError::new(
            ErrorKind::TooLong {
                len: src.len(),
                max: MAX_FILTER_LEN,
            },
            Span::new(MAX_FILTER_LEN.min(src.len()), src.len()),
        ));
    }
    let mut lx = Lexer { src, pos: 0 };
    let mut out = Vec::new();
    while let Some(c) = lx.peek() {
        let start = lx.pos;
        match c {
            _ if c.is_whitespace() => lx.bump(c),
            '(' | ')' | '-' => {
                lx.bump(c);
                let kind = match c {
                    '(' => TokenKind::LParen,
                    ')' => TokenKind::RParen,
                    _ => TokenKind::Minus,
                };
                out.push(Token {
                    kind,
                    span: Span::new(start, lx.pos),
                });
            }
            _ => lx.term(&mut out)?,
        }
    }
    Ok(out)
}

struct Lexer<'a> {
    src: &'a str,
    pos: usize,
}

const fn is_boundary(c: char) -> bool {
    c.is_whitespace() || c == '(' || c == ')'
}

fn is_field_name(s: &str) -> bool {
    s.starts_with(|c: char| c.is_alphabetic())
        && s.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

impl Lexer<'_> {
    fn peek(&self) -> Option<char> {
        self.src.get(self.pos..)?.chars().next()
    }

    const fn bump(&mut self, c: char) {
        self.pos += c.len_utf8();
    }

    fn rest(&self) -> &str {
        self.src.get(self.pos..).unwrap_or("")
    }

    /// One term starting at `self.pos`: a field with its value, or a word.
    fn term(&mut self, out: &mut Vec<Token>) -> Result<(), ParseError> {
        let start = self.pos;
        let field = self.field_prefix();
        match field {
            Some((name, sep, name_len)) => {
                self.pos = start + name_len + 1;
                out.push(Token {
                    kind: TokenKind::Field { name, sep },
                    span: Span::new(start, self.pos),
                });
                match self.peek() {
                    Some(c) if !is_boundary(c) => {
                        if sep == Sep::Tilde && c == '/' {
                            self.regex(out)?;
                        } else {
                            self.word(out)?;
                        }
                    }
                    _ => {}
                }
                Ok(())
            }
            _ => self.word(out),
        }
    }

    /// The `name:` or `name~` at the cursor, as the lower-cased name, its
    /// separator and the byte length of the name; `None` when the term is a
    /// plain word.
    fn field_prefix(&self) -> Option<(String, Sep, usize)> {
        let rest = self.rest();
        let name_len = rest
            .find(|c: char| is_boundary(c) || matches!(c, '"' | ':' | '~'))
            .unwrap_or(rest.len());
        let name = rest.get(..name_len)?;
        let sep = match rest.get(name_len..)?.chars().next()? {
            ':' => Sep::Colon,
            '~' => Sep::Tilde,
            _ => return None,
        };
        let is_url = rest
            .get(name_len + 1..)
            .is_some_and(|r| r.starts_with("//"));
        (is_field_name(name) && !(sep == Sep::Colon && is_url))
            .then(|| (name.to_lowercase(), sep, name_len))
    }

    /// A run of characters up to whitespace or a parenthesis; quotes group.
    fn word(&mut self, out: &mut Vec<Token>) -> Result<(), ParseError> {
        let start = self.pos;
        let mut text = String::new();
        let mut quoted = false;
        while let Some(c) = self.peek() {
            if is_boundary(c) {
                break;
            }
            if c == '"' {
                quoted = true;
                self.quoted(&mut text)?;
            } else {
                text.push(c);
                self.bump(c);
            }
        }
        out.push(Token {
            kind: TokenKind::Word { text, quoted },
            span: Span::new(start, self.pos),
        });
        Ok(())
    }

    /// A `"..."` segment; `self.pos` is on the opening quote.
    fn quoted(&mut self, text: &mut String) -> Result<(), ParseError> {
        let open = self.pos;
        self.pos += 1;
        loop {
            let Some(c) = self.peek() else {
                return Err(ParseError::new(
                    ErrorKind::UnterminatedQuote,
                    Span::new(open, self.src.len()),
                ));
            };
            self.bump(c);
            match c {
                '"' => return Ok(()),
                '\\' => match self.peek() {
                    Some(n @ ('"' | '\\')) => {
                        text.push(n);
                        self.bump(n);
                    }
                    _ => text.push('\\'),
                },
                _ => text.push(c),
            }
        }
    }

    /// A `/pattern/flags` literal; `self.pos` is on the opening slash.
    fn regex(&mut self, out: &mut Vec<Token>) -> Result<(), ParseError> {
        let open = self.pos;
        self.pos += 1;
        let body_start = self.pos;
        let body_end = loop {
            let Some(c) = self.peek() else {
                return Err(ParseError::new(
                    ErrorKind::UnterminatedRegex,
                    Span::new(open, self.src.len()),
                ));
            };
            if c == '/' {
                break self.pos;
            }
            self.bump(c);
            if let ('\\', Some(n)) = (c, self.peek()) {
                self.bump(n);
            }
        };
        self.pos += 1;
        let flags_start = self.pos;
        while let Some(c) = self.peek() {
            if is_boundary(c) {
                break;
            }
            self.bump(c);
        }
        let flags = self.src.get(flags_start..self.pos).unwrap_or("");
        let case_insensitive = match flags {
            "" => false,
            "i" => true,
            _ => {
                return Err(ParseError::new(
                    ErrorKind::UnknownRegexFlag {
                        flags: flags.to_owned(),
                    },
                    Span::new(flags_start, self.pos),
                ));
            }
        };
        out.push(Token {
            kind: TokenKind::Regex {
                pattern: self.src.get(body_start..body_end).unwrap_or("").to_owned(),
                case_insensitive,
            },
            span: Span::new(open, self.pos),
        });
        Ok(())
    }
}
