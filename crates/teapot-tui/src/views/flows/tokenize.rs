//! Our HTTP-head and XML tokenizers (ftui has neither).
//!
//! Both are single linear passes over text that is already bounded (a head
//! from `flows show` is at most 64 KiB, a body at most the pane's fetch
//! size), keep no stack, and return every byte of the input in exactly one
//! [`Piece`], in order, split into lines at `\n`. They never fail: text they
//! cannot read is [`Class::Plain`]. Escaping is done afterwards
//! (`body::escape_lines`).
//!
//! Owner: bn-2un.

use crate::render_backend::highlight::{Class, Piece, Pieces};

/// A head as `flows show` gives it, tokenized.
///
/// A request line (`GET /x HTTP/1.1`) or a status line (`HTTP/1.1 200 OK`),
/// then `Name: value` lines in the order and casing received. Lines that
/// are neither (a cut marker) are muted.
#[must_use]
pub fn http_head(text: &str) -> Vec<Pieces> {
    text.split('\n')
        .enumerate()
        .map(|(n, line)| {
            if n == 0 {
                first_line(line)
            } else {
                header_line(line)
            }
        })
        .collect()
}

fn first_line(line: &str) -> Pieces {
    let mut words = line.splitn(3, ' ');
    let (a, b, c) = (words.next(), words.next(), words.next());
    let mut out = Vec::new();
    let mut push = |text: &str, class| {
        if !text.is_empty() {
            out.push(Piece::new(text, class));
        }
    };
    if line.starts_with("HTTP/") {
        push(a.unwrap_or(""), Class::Version);
        if let Some(code) = b {
            push(" ", Class::Plain);
            let class = match code.as_bytes().first() {
                Some(b'1' | b'2' | b'3') => Class::StatusOk,
                Some(b'4') => Class::StatusClient,
                _ => Class::StatusServer,
            };
            push(code, class);
        }
        if let Some(reason) = c {
            push(" ", Class::Plain);
            push(reason, Class::Plain);
        }
    } else if line.starts_with('(') {
        push(line, Class::Muted);
    } else {
        push(a.unwrap_or(""), Class::Method);
        if let Some(target) = b {
            push(" ", Class::Plain);
            push(target, Class::Target);
        }
        if let Some(version) = c {
            push(" ", Class::Plain);
            push(version, Class::Version);
        }
    }
    out
}

/// One `Name: value` header line (a multipart part's head has only these).
#[must_use]
pub fn header_line(line: &str) -> Pieces {
    if line.starts_with('…') {
        return vec![Piece::new(line, Class::Muted)];
    }
    match line.split_once(':') {
        Some((name, value)) => {
            let mut out = vec![
                Piece::new(name, Class::HeaderName),
                Piece::new(":", Class::Punct),
            ];
            if !value.is_empty() {
                out.push(Piece::new(value, Class::HeaderValue));
            }
            out
        }
        None if line.is_empty() => Vec::new(),
        None => vec![Piece::new(line, Class::Plain)],
    }
}

/// Where the XML scanner is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Xml {
    /// Between tags.
    Text,
    /// Inside `<name ...>` after the name.
    InTag,
}

/// XML (and XML-like markup) tokenized: tags, attributes, values, comments,
/// CDATA, processing instructions, doctypes, entities and text.
#[must_use]
pub fn xml(text: &str) -> Vec<Pieces> {
    let mut tokens: Vec<(usize, usize, Class)> = Vec::new();
    let bytes = text.as_bytes();
    let mut at = 0;
    let mut state = Xml::Text;
    while at < bytes.len() {
        let rest = &text[at..];
        let start = at;
        match state {
            Xml::Text => {
                if rest.starts_with("<!--") {
                    at += rest.find("-->").map_or(rest.len(), |i| i + 3);
                    tokens.push((start, at, Class::Comment));
                } else if rest.starts_with("<![CDATA[") {
                    at += rest.find("]]>").map_or(rest.len(), |i| i + 3);
                    tokens.push((start, at, Class::String));
                } else if rest.starts_with("<?") {
                    at += rest.find("?>").map_or(rest.len(), |i| i + 2);
                    tokens.push((start, at, Class::Keyword));
                } else if rest.starts_with("<!") {
                    at += rest.find('>').map_or(rest.len(), |i| i + 1);
                    tokens.push((start, at, Class::Keyword));
                } else if rest.starts_with('<') {
                    let open = if rest.starts_with("</") { 2 } else { 1 };
                    tokens.push((start, start + open, Class::Punct));
                    at += open;
                    let name = name_len(&text[at..]);
                    if name > 0 {
                        tokens.push((at, at + name, Class::Tag));
                        at += name;
                    }
                    state = Xml::InTag;
                } else if rest.starts_with('&') {
                    let end = rest
                        .char_indices()
                        .take(32)
                        .find(|&(_, c)| c == ';' || c == '<' || c.is_whitespace())
                        .filter(|&(_, c)| c == ';')
                        .map_or(1, |(i, _)| i + 1);
                    at += end;
                    tokens.push((start, at, Class::Literal));
                } else {
                    at += rest.find(['<', '&']).unwrap_or(rest.len());
                    tokens.push((start, at, Class::Plain));
                }
            }
            Xml::InTag => {
                let c = rest.chars().next().unwrap_or(' ');
                if rest.starts_with("/>") {
                    at += 2;
                    tokens.push((start, at, Class::Punct));
                    state = Xml::Text;
                } else if c == '>' {
                    at += 1;
                    tokens.push((start, at, Class::Punct));
                    state = Xml::Text;
                } else if c == '"' || c == '\'' {
                    at += 1 + rest[1..].find(c).map_or(rest.len() - 1, |i| i + 1);
                    tokens.push((start, at, Class::String));
                } else if c == '=' {
                    at += 1;
                    tokens.push((start, at, Class::Punct));
                } else if c.is_whitespace() {
                    at += rest
                        .find(|c: char| !c.is_whitespace())
                        .unwrap_or(rest.len());
                    tokens.push((start, at, Class::Plain));
                } else {
                    let name = name_len(rest).max(c.len_utf8());
                    at += name;
                    tokens.push((start, at, Class::Attr));
                }
            }
        }
    }
    split_lines(text, &tokens)
}

/// Bytes of the XML name at the start of `s` (letters, digits, `_:.-` and
/// any non-ASCII character).
fn name_len(s: &str) -> usize {
    s.find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | ':' | '.' | '-') || !c.is_ascii()))
        .unwrap_or(s.len())
}

/// Tokens covering `text` in order, as lines of pieces split at `\n`.
fn split_lines(text: &str, tokens: &[(usize, usize, Class)]) -> Vec<Pieces> {
    let mut lines: Vec<Pieces> = vec![Vec::new()];
    for &(start, end, class) in tokens {
        let Some(token) = text.get(start..end) else {
            continue;
        };
        let mut parts = token.split('\n');
        if let Some(first) = parts.next()
            && !first.is_empty()
            && let Some(line) = lines.last_mut()
        {
            line.push(Piece::new(first, class));
        }
        for part in parts {
            let mut line = Vec::new();
            if !part.is_empty() {
                line.push(Piece::new(part, class));
            }
            lines.push(line);
        }
    }
    lines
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

    fn classes(line: &Pieces) -> Vec<(&str, Class)> {
        line.iter().map(|p| (p.text.as_str(), p.class)).collect()
    }

    #[test]
    fn a_request_head_keeps_order_and_casing() {
        let head = "POST /v1/orders HTTP/1.1\nHost: api.example.com\nX-Weird-CASE: a: b\ncontent-length: 2";
        let lines = http_head(head);
        assert_eq!(joined(&lines), head);
        assert_eq!(
            classes(&lines[0]),
            [
                ("POST", Class::Method),
                (" ", Class::Plain),
                ("/v1/orders", Class::Target),
                (" ", Class::Plain),
                ("HTTP/1.1", Class::Version)
            ]
        );
        assert_eq!(
            classes(&lines[2]),
            [
                ("X-Weird-CASE", Class::HeaderName),
                (":", Class::Punct),
                (" a: b", Class::HeaderValue)
            ]
        );
    }

    #[test]
    fn a_status_line_is_coloured_by_class() {
        for (line, class) in [
            ("HTTP/1.1 200 OK", Class::StatusOk),
            ("HTTP/1.1 404 Not Found", Class::StatusClient),
            ("HTTP/1.1 502 Bad Gateway", Class::StatusServer),
        ] {
            let lines = http_head(line);
            assert_eq!(joined(&lines), line);
            assert_eq!(lines[0][2].class, class);
        }
    }

    #[test]
    fn xml_tokens_cover_the_text() {
        let doc = "<?xml version=\"1.0\"?>\n<!-- note -->\n<order id='7' paid>\n  <item>tea &amp; cake</item>\n  <![CDATA[<raw>]]>\n  <empty/>\n</order>";
        let lines = xml(doc);
        assert_eq!(joined(&lines), doc);
        assert_eq!(lines[0][0].class, Class::Keyword);
        assert_eq!(lines[1][0].class, Class::Comment);
        assert_eq!(
            classes(&lines[2]),
            [
                ("<", Class::Punct),
                ("order", Class::Tag),
                (" ", Class::Plain),
                ("id", Class::Attr),
                ("=", Class::Punct),
                ("'7'", Class::String),
                (" ", Class::Plain),
                ("paid", Class::Attr),
                (">", Class::Punct),
            ]
        );
        assert!(
            lines[3]
                .iter()
                .any(|p| p.text == "&amp;" && p.class == Class::Literal)
        );
        assert!(lines[4].iter().any(|p| p.class == Class::String));
    }

    #[test]
    fn broken_and_hostile_markup_never_loses_text() {
        let alphabet: Vec<char> = "<>/!?-[]=\"'& \n\tabé😀\u{1b};".chars().collect();
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..500 {
            let mut text = String::new();
            for _ in 0..48 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let i = usize::try_from(seed % alphabet.len() as u64).unwrap_or(0);
                text.push(alphabet[i]);
            }
            assert_eq!(joined(&xml(&text)), text);
            assert_eq!(joined(&http_head(&text)), text);
        }
    }
}
