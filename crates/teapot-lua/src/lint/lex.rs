//! A small Lua 5.4 lexer for the lint pass: tokens with line numbers.
//!
//! Only used after the file compiled, so the input is valid Lua; it still
//! never panics and never reads past the end on malformed input (a lone
//! quote, an unterminated long string): it stops at the end of the text.
//! It does not run or compile anything.

/// What a token is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An identifier.
    Name,
    /// A reserved word.
    Keyword,
    /// A string literal; `text` holds the decoded bytes (lossy UTF-8).
    Str,
    /// A number literal.
    Number,
    /// An operator or bracket.
    Sym,
}

/// One token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    /// The kind.
    pub kind: Kind,
    /// The text: the name, keyword or symbol; the decoded content of a
    /// string.
    pub text: String,
    /// The 1-based line the token starts on.
    pub line: u32,
}

impl Token {
    /// True for the symbol or keyword `text`.
    #[must_use]
    pub fn is(&self, text: &str) -> bool {
        matches!(self.kind, Kind::Sym | Kind::Keyword) && self.text == text
    }

    /// True for a name token.
    #[must_use]
    pub fn is_name(&self) -> bool {
        self.kind == Kind::Name
    }
}

const KEYWORDS: &[&str] = &[
    "and", "break", "do", "else", "elseif", "end", "false", "for", "function", "goto", "if", "in",
    "local", "nil", "not", "or", "repeat", "return", "then", "true", "until", "while",
];

/// Splits `src` into tokens, dropping comments and whitespace.
#[must_use]
pub fn tokens(src: &[u8]) -> Vec<Token> {
    let mut lexer = Lexer {
        src,
        at: 0,
        line: 1,
        out: Vec::new(),
    };
    lexer.run();
    lexer.out
}

struct Lexer<'a> {
    src: &'a [u8],
    at: usize,
    line: u32,
    out: Vec<Token>,
}

impl Lexer<'_> {
    fn peek(&self, ahead: usize) -> Option<u8> {
        self.src.get(self.at + ahead).copied()
    }

    fn push(&mut self, kind: Kind, text: String, line: u32) {
        self.out.push(Token { kind, text, line });
    }

    fn run(&mut self) {
        if self.src.starts_with(b"#") {
            while self.peek(0).is_some_and(|b| b != b'\n') {
                self.at += 1;
            }
        }
        while let Some(b) = self.peek(0) {
            match b {
                b'\n' => {
                    self.line = self.line.saturating_add(1);
                    self.at += 1;
                }
                b' ' | b'\t' | b'\r' | 0x0b | 0x0c => self.at += 1,
                b'-' if self.peek(1) == Some(b'-') => self.comment(),
                b'"' | b'\'' => self.string(b),
                b'[' if self.long_open().is_some() => {
                    let line = self.line;
                    let text = self.long_string();
                    self.push(Kind::Str, text, line);
                }
                b'0'..=b'9' => self.number(),
                b'.' if self.peek(1).is_some_and(|d| d.is_ascii_digit()) => self.number(),
                b if b == b'_' || b.is_ascii_alphabetic() || b >= 0x80 => self.word(),
                _ => self.symbol(),
            }
        }
    }

    /// At `[`: the level of a long bracket opening (`[==[` is 2).
    fn long_open(&self) -> Option<usize> {
        let mut n = 1;
        while self.peek(n) == Some(b'=') {
            n += 1;
        }
        (self.peek(n) == Some(b'[')).then(|| n - 1)
    }

    fn long_string(&mut self) -> String {
        let level = self.long_open().unwrap_or(0);
        self.at += level + 2;
        if self.peek(0) == Some(b'\r') {
            self.at += 1;
        }
        if self.peek(0) == Some(b'\n') {
            self.line = self.line.saturating_add(1);
            self.at += 1;
        }
        let start = self.at;
        let mut close = vec![b']'];
        close.extend(std::iter::repeat_n(b'=', level));
        close.push(b']');
        while self.at < self.src.len() {
            if self.src[self.at..].starts_with(&close) {
                let text = String::from_utf8_lossy(&self.src[start..self.at]).into_owned();
                self.at += close.len();
                return text;
            }
            if self.src[self.at] == b'\n' {
                self.line = self.line.saturating_add(1);
            }
            self.at += 1;
        }
        String::from_utf8_lossy(&self.src[start..]).into_owned()
    }

    fn comment(&mut self) {
        self.at += 2;
        if self.peek(0) == Some(b'[') && self.long_open().is_some() {
            let _ = self.long_string();
            return;
        }
        while self.peek(0).is_some_and(|b| b != b'\n') {
            self.at += 1;
        }
    }

    fn string(&mut self, quote: u8) {
        let line = self.line;
        self.at += 1;
        let mut bytes = Vec::new();
        while let Some(b) = self.peek(0) {
            self.at += 1;
            match b {
                _ if b == quote => break,
                b'\n' => {
                    // An unterminated string: stop at the line end.
                    self.line = self.line.saturating_add(1);
                    break;
                }
                b'\\' => self.escape(&mut bytes),
                _ => bytes.push(b),
            }
        }
        let text = String::from_utf8_lossy(&bytes).into_owned();
        self.push(Kind::Str, text, line);
    }

    fn escape(&mut self, bytes: &mut Vec<u8>) {
        let Some(c) = self.peek(0) else { return };
        self.at += 1;
        match c {
            b'a' => bytes.push(7),
            b'b' => bytes.push(8),
            b'f' => bytes.push(12),
            b'n' => bytes.push(b'\n'),
            b'r' => bytes.push(b'\r'),
            b't' => bytes.push(b'\t'),
            b'v' => bytes.push(11),
            b'\n' => {
                self.line = self.line.saturating_add(1);
                bytes.push(b'\n');
            }
            b'x' => {
                let mut value = 0u8;
                for _ in 0..2 {
                    if let Some(d) = self.peek(0).and_then(|h| char::from(h).to_digit(16)) {
                        value = value
                            .wrapping_mul(16)
                            .wrapping_add(u8::try_from(d).unwrap_or(0));
                        self.at += 1;
                    }
                }
                bytes.push(value);
            }
            b'z' => {
                while let Some(w) = self.peek(0) {
                    if !w.is_ascii_whitespace() {
                        break;
                    }
                    if w == b'\n' {
                        self.line = self.line.saturating_add(1);
                    }
                    self.at += 1;
                }
            }
            b'0'..=b'9' => {
                let mut value = u32::from(c - b'0');
                for _ in 0..2 {
                    if let Some(d) = self.peek(0).filter(u8::is_ascii_digit) {
                        value = value * 10 + u32::from(d - b'0');
                        self.at += 1;
                    }
                }
                bytes.push(u8::try_from(value & 0xff).unwrap_or(0));
            }
            b'u' => {
                // \u{XXX}
                if self.peek(0) == Some(b'{') {
                    self.at += 1;
                    let mut value = 0u32;
                    while let Some(h) = self.peek(0) {
                        self.at += 1;
                        let Some(d) = char::from(h).to_digit(16) else {
                            break;
                        };
                        value = value.saturating_mul(16).saturating_add(d);
                    }
                    let ch = char::from_u32(value).unwrap_or('\u{fffd}');
                    let mut buf = [0u8; 4];
                    bytes.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
            }
            other => bytes.push(other),
        }
    }

    fn number(&mut self) {
        let line = self.line;
        let start = self.at;
        let hex = self.peek(0) == Some(b'0') && matches!(self.peek(1), Some(b'x' | b'X'));
        while let Some(b) = self.peek(0) {
            let exponent = if hex {
                matches!(b, b'p' | b'P')
            } else {
                matches!(b, b'e' | b'E')
            };
            if b.is_ascii_alphanumeric() || b == b'.' || b == b'_' {
                self.at += 1;
                if exponent && matches!(self.peek(0), Some(b'+' | b'-')) {
                    self.at += 1;
                }
            } else {
                break;
            }
        }
        let text = String::from_utf8_lossy(&self.src[start..self.at]).into_owned();
        self.push(Kind::Number, text, line);
    }

    fn word(&mut self) {
        let line = self.line;
        let start = self.at;
        while self
            .peek(0)
            .is_some_and(|b| b == b'_' || b.is_ascii_alphanumeric() || b >= 0x80)
        {
            self.at += 1;
        }
        let text = String::from_utf8_lossy(&self.src[start..self.at]).into_owned();
        let kind = if KEYWORDS.contains(&text.as_str()) {
            Kind::Keyword
        } else {
            Kind::Name
        };
        self.push(kind, text, line);
    }

    fn symbol(&mut self) {
        let line = self.line;
        let rest = &self.src[self.at..];
        let len = [
            &b"..."[..],
            b"..",
            b"==",
            b"~=",
            b"<=",
            b">=",
            b"::",
            b"//",
            b"<<",
            b">>",
        ]
        .iter()
        .find(|s| rest.starts_with(s))
        .map_or(1, |s| s.len());
        let text = String::from_utf8_lossy(&rest[..len.min(rest.len())]).into_owned();
        self.at += len;
        self.push(Kind::Sym, text, line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(src: &str) -> Vec<String> {
        tokens(src.as_bytes()).into_iter().map(|t| t.text).collect()
    }

    #[test]
    fn comments_strings_and_lines() {
        let toks = tokens(
            b"-- c\nlocal x = \"a\\n\\x41\" --[[ long\ncomment ]] t.on('r')\n[==[ ]] x ]==]",
        );
        let names: Vec<_> = toks.iter().map(|t| (t.text.as_str(), t.line)).collect();
        assert_eq!(names[0], ("local", 2));
        assert_eq!(names[3], ("a\nA", 2));
        assert_eq!(names[4], ("t", 3));
        assert_eq!(names.last().map(|n| n.1), Some(4));
        assert_eq!(toks.last().map(|t| t.text.as_str()), Some(" ]] x "));
    }

    #[test]
    fn multi_char_symbols_and_numbers() {
        assert_eq!(
            texts("a == b ~= c .. d ... 0x1p-4 1e+5 3.5"),
            [
                "a", "==", "b", "~=", "c", "..", "d", "...", "0x1p-4", "1e+5", "3.5"
            ]
        );
    }

    #[test]
    fn hostile_input_does_not_panic() {
        for src in [
            &b"\"abc"[..],
            b"[==[ never closed",
            b"--[[ open",
            b"\\",
            b"0x",
            b"'\\x",
            b"\xff\xfe",
        ] {
            let _ = tokens(src);
        }
    }
}
