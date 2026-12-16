//! Syntax highlighting and the JSON fold view, as teapot types.
//!
//! - [`highlight`]: the tokenizers behind ftui's `SyntaxHighlighter` (the
//!   `syntax` feature) for JSON, HTML, JavaScript and CSS, turned into
//!   [`Piece`]s of a teapot [`Class`]. Token ranges that do not fall on
//!   character boundaries are snapped, so every byte of the input comes back
//!   in exactly one piece, in order: highlighting never drops or adds text.
//! - [`width`]: the columns a string takes, for views that wrap by hand.
//!
//! The HTTP-head and XML tokenizers (ftui has neither) are ours, in
//! `views/flows/tokenize.rs`; they produce the same [`Piece`]s.
//!
//! Nothing here escapes: the message view escapes every piece before it is
//! drawn (`views/flows/body.rs`).
//!
//! Owner: bn-2un.

use ftui_extras::syntax::{
    JsonTokenizer, LineState, TokenKind, Tokenizer, css_tokenizer, html_tokenizer,
    javascript_tokenizer,
};

use super::{Color, Role, Style};

/// What a piece of highlighted text is. [`Class::style`] gives its look.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Class {
    /// Text with no particular meaning.
    Plain,
    /// Secondary text: notes, markers, placeholders.
    Muted,
    /// A request method.
    Method,
    /// A request target or URL.
    Target,
    /// An HTTP version.
    Version,
    /// A status code of 1xx to 3xx.
    StatusOk,
    /// A status code of 4xx.
    StatusClient,
    /// A status code of 5xx (or anything else).
    StatusServer,
    /// A header name.
    HeaderName,
    /// A header value.
    HeaderValue,
    /// Punctuation: `:`, `=`, brackets.
    Punct,
    /// An object key, a form field name.
    Key,
    /// A string value.
    String,
    /// A number.
    Number,
    /// `true`, `false`, `null`, an entity.
    Literal,
    /// A keyword, a processing instruction, a doctype.
    Keyword,
    /// A comment.
    Comment,
    /// A markup tag name.
    Tag,
    /// A markup attribute name.
    Attr,
    /// Text the tokenizer could not read.
    Error,
    /// An escaped control or invisible character (`\x1b`): never the
    /// character itself.
    Escape,
}

impl Class {
    /// The look of this class.
    #[must_use]
    pub const fn style(self) -> Style {
        match self {
            Self::Plain | Self::HeaderValue => Style::new(),
            Self::Muted | Self::Comment | Self::Punct | Self::Version => Role::Muted.style(),
            Self::Method | Self::Keyword => Style::new().fg(Color::MAGENTA).bold(),
            Self::Target => Style::new().fg(Color::CYAN),
            Self::StatusOk => Role::Success.style().bold(),
            Self::StatusClient => Role::Warning.style(),
            Self::StatusServer | Self::Error => Role::Error.style(),
            Self::HeaderName | Self::Key | Self::Attr => Style::new().fg(Color::BLUE),
            Self::String => Style::new().fg(Color::GREEN),
            Self::Number | Self::Literal => Style::new().fg(Color::YELLOW),
            Self::Tag => Style::new().fg(Color::CYAN).bold(),
            Self::Escape => Style::new().fg(Color::RED).reverse(),
        }
    }
}

/// A run of text of one [`Class`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Piece {
    /// The text: one line's worth, never a newline.
    pub text: String,
    /// What it is.
    pub class: Class,
}

impl Piece {
    /// A piece.
    #[must_use]
    pub fn new(text: impl Into<String>, class: Class) -> Self {
        Self {
            text: text.into(),
            class,
        }
    }
}

/// One line of pieces.
pub type Pieces = Vec<Piece>;

/// Word-wraps escaped pieces into styled visual rows. Long words can span
/// rows so the complete text stays available when the pane is narrow.
pub(crate) fn wrap_words(pieces: Pieces, width: usize) -> Vec<super::surface::Line<'static>> {
    use super::style;
    use super::surface::{Line, Span};

    let line = ftui_text::Line::from_spans(
        pieces
            .into_iter()
            .map(|piece| ftui_text::Span::styled(piece.text, style::to_ftui(piece.class.style()))),
    );
    line.wrap(width, ftui_text::WrapMode::WordChar)
        .into_iter()
        .map(|line| {
            Line::from_spans(line.into_iter().map(|span| {
                Span::styled(
                    span.content.into_owned(),
                    span.style.map_or_else(Style::new, style::from_ftui),
                )
            }))
        })
        .collect()
}

/// A language [`highlight`] knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    /// JSON that did not parse (cut or broken): highlighted as far as it goes.
    Json,
    /// HTML.
    Html,
    /// JavaScript.
    Js,
    /// CSS.
    Css,
}

/// `text` highlighted as `lang`, one entry per line (split at `\n`; a `\r`
/// before it is kept for the escaper to show). Every byte of each line is in
/// exactly one piece.
#[must_use]
pub fn highlight(text: &str, lang: Lang) -> Vec<Pieces> {
    match lang {
        Lang::Json => {
            let mut lines = run(&JsonTokenizer, text);
            for line in &mut lines {
                mark_keys(line);
            }
            lines
        }
        Lang::Html => run(&html_tokenizer(), text),
        Lang::Js => run(&javascript_tokenizer(), text),
        Lang::Css => run(&css_tokenizer(), text),
    }
}

fn run(tokenizer: &dyn Tokenizer, text: &str) -> Vec<Pieces> {
    let mut state = LineState::Normal;
    let mut out = Vec::new();
    for line in text.split('\n') {
        let (tokens, next) = tokenizer.tokenize_line(line, state);
        state = next;
        let mut pieces = Vec::with_capacity(tokens.len());
        let mut last = 0;
        for token in tokens {
            let start = snap(line, token.range.start.max(last));
            let end = snap(line, token.range.end.max(start));
            if start > last {
                pieces.push(Piece::new(&line[last..start], Class::Plain));
            }
            if end > start {
                pieces.push(Piece::new(&line[start..end], class_of(token.kind)));
            }
            last = last.max(end);
        }
        if last < line.len() {
            pieces.push(Piece::new(&line[last..], Class::Plain));
        }
        out.push(pieces);
    }
    out
}

/// A JSON string followed by `:` is an object key.
fn mark_keys(line: &mut [Piece]) {
    for i in 0..line.len() {
        if line[i].class != Class::String {
            continue;
        }
        let next = line[i + 1..]
            .iter()
            .map(|p| p.text.trim_start())
            .find(|t| !t.is_empty());
        if next.is_some_and(|t| t.starts_with(':')) {
            line[i].class = Class::Key;
        }
    }
}

/// The first character boundary at or after `at`, at most the end.
fn snap(s: &str, at: usize) -> usize {
    let mut at = at.min(s.len());
    while !s.is_char_boundary(at) {
        at += 1;
    }
    at
}

const fn class_of(kind: TokenKind) -> Class {
    match kind {
        TokenKind::Keyword
        | TokenKind::KeywordControl
        | TokenKind::KeywordType
        | TokenKind::KeywordModifier
        | TokenKind::Macro
        | TokenKind::Heading => Class::Keyword,
        TokenKind::String | TokenKind::StringEscape | TokenKind::Link => Class::String,
        TokenKind::Number => Class::Number,
        TokenKind::Boolean | TokenKind::Constant | TokenKind::Lifetime => Class::Literal,
        TokenKind::Type | TokenKind::Label => Class::Tag,
        TokenKind::Function | TokenKind::Attribute => Class::Attr,
        TokenKind::Comment | TokenKind::CommentBlock | TokenKind::CommentDoc => Class::Comment,
        TokenKind::Operator | TokenKind::Punctuation | TokenKind::Delimiter => Class::Punct,
        TokenKind::Error => Class::Error,
        TokenKind::Identifier | TokenKind::Emphasis | TokenKind::Whitespace | TokenKind::Text => {
            Class::Plain
        }
    }
}

/// The columns `text` takes on screen ([`super::cols::display_cols`]).
#[must_use]
pub fn width(text: &str) -> usize {
    super::cols::display_cols(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn joined(lines: &[Pieces]) -> String {
        lines
            .iter()
            .map(|l| l.iter().map(|p| p.text.as_str()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn highlighting_keeps_every_byte_in_order() {
        let samples = [
            r#"{"a": "\é", "b": [1, true, null]}"#,
            "<p class=\"x\">héllo <!-- c --></p>\n<script>var a = 'ü';</script>",
            "body { color: #fff; } /* ü */",
            "function f(a) { return `x${a}`; }\r\n// ok",
            "\"\\",
            "",
        ];
        for text in samples {
            for lang in [Lang::Json, Lang::Html, Lang::Js, Lang::Css] {
                assert_eq!(joined(&highlight(text, lang)), text, "{lang:?} {text:?}");
            }
        }
    }

    #[test]
    fn hostile_bytes_never_panic_or_lose_text() {
        // A small deterministic generator: printable, quotes, backslashes,
        // brackets, controls and multi-byte characters.
        let alphabet: Vec<char> = "{}[]<>\"'`\\/*-!:=;,. \n\r\tazé€😀\u{1b}\u{0}\u{202e}"
            .chars()
            .collect();
        let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
        for _ in 0..400 {
            let mut text = String::new();
            for _ in 0..64 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let i = usize::try_from(seed % alphabet.len() as u64).unwrap_or(0);
                text.push(alphabet[i]);
            }
            for lang in [Lang::Json, Lang::Html, Lang::Js, Lang::Css] {
                assert_eq!(joined(&highlight(&text, lang)), text);
            }
        }
    }
}
