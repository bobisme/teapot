//! Pretty-printers for the text types.
//!
//! Each printer is a single linear pass that copies tokens and adds layout;
//! none builds a tree, so depth and size cost nothing beyond the output, which
//! is capped. They are for display: invalid input is laid out as far as it
//! goes and the rest copied as it is, never refused. Search uses the text as
//! received, not this.
//!
//! Owner: bn-3tf.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_PAD_INDIFFERENT, URL_SAFE_PAD_INDIFFERENT};

use super::Kind;

/// Indent per level.
const INDENT: &str = "  ";

/// Deepest indentation printed; deeper levels stay at this column, so a
/// hostile nesting cannot turn a small body into a huge one.
const MAX_INDENT_LEVEL: usize = 64;

/// A pretty-printed body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pretty {
    /// The text, at most the requested number of bytes.
    pub text: String,
    /// The output limit cut it short.
    pub truncated: bool,
}

/// Output capped at `max` bytes, cut on a character boundary.
struct Out {
    text: String,
    max: usize,
    truncated: bool,
}

impl Out {
    fn new(max: usize, hint: usize) -> Self {
        Self {
            text: String::with_capacity(hint.saturating_mul(2).min(max)),
            max,
            truncated: false,
        }
    }

    fn push(&mut self, s: &str) {
        if self.truncated {
            return;
        }
        if self.text.len() + s.len() <= self.max {
            self.text.push_str(s);
            return;
        }
        let mut end = self.max - self.text.len();
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        self.text.push_str(&s[..end]);
        self.truncated = true;
    }

    fn newline(&mut self, level: usize) {
        self.push("\n");
        for _ in 0..level.min(MAX_INDENT_LEVEL) {
            self.push(INDENT);
        }
    }

    fn finish(self) -> Pretty {
        Pretty {
            text: self.text,
            truncated: self.truncated,
        }
    }
}

/// Lay out `text` (a body already converted to text) as `kind`, in at most
/// `max` bytes. Kinds without a printer (text, multipart, binary) are copied.
#[must_use]
pub fn pretty(kind: &Kind, text: &str, max: usize) -> Pretty {
    match kind {
        Kind::Json => json(text, max),
        Kind::GraphQl { .. } if text.trim_start().starts_with(['{', '[']) => json(text, max),
        Kind::Form => form(text, max),
        Kind::Xml => markup(text, max, false),
        Kind::Html => markup(text, max, true),
        Kind::Jwt => jwt(text, max),
        Kind::Base64Json => base64_json(text, max),
        _ => {
            let mut out = Out::new(max, text.len());
            out.push(text);
            out.finish()
        }
    }
}

/// Re-indent JSON: two spaces per level, one member per line, strings copied
/// byte for byte.
#[must_use]
pub fn json(text: &str, max: usize) -> Pretty {
    let mut out = Out::new(max, text.len());
    json_into(&mut out, text);
    out.finish()
}

fn json_into(out: &mut Out, text: &str) {
    let mut level = 0usize;
    let mut rest = text.trim();
    // The last structural token, to keep `{}` and `[]` on one line.
    let mut just_opened = false;
    while !rest.is_empty() && !out.truncated {
        let Some(c) = rest.chars().next() else {
            break;
        };
        match c {
            '"' => {
                let end = string_end(rest);
                if just_opened {
                    out.newline(level);
                }
                out.push(&rest[..end]);
                rest = &rest[end..];
                just_opened = false;
                continue;
            }
            '{' | '[' => {
                if just_opened {
                    out.newline(level);
                }
                out.push(if c == '{' { "{" } else { "[" });
                level += 1;
                just_opened = true;
            }
            '}' | ']' => {
                level = level.saturating_sub(1);
                if !just_opened {
                    out.newline(level);
                }
                out.push(if c == '}' { "}" } else { "]" });
                just_opened = false;
            }
            ',' => {
                out.push(",");
                out.newline(level);
            }
            ':' => out.push(": "),
            c if c.is_whitespace() => {}
            _ => {
                let end = rest
                    .find(|c: char| {
                        matches!(c, ',' | ':' | '{' | '}' | '[' | ']' | '"') || c.is_whitespace()
                    })
                    .unwrap_or(rest.len())
                    .max(c.len_utf8());
                if just_opened {
                    out.newline(level);
                }
                out.push(&rest[..end]);
                rest = &rest[end..];
                just_opened = false;
                continue;
            }
        }
        rest = &rest[c.len_utf8()..];
    }
}

/// The byte offset just past the JSON string starting `s` (or the end).
const fn string_end(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut at = 1;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => at += 2,
            b'"' => return at + 1,
            _ => at += 1,
        }
    }
    s.len()
}

/// One `key = value` pair per line, percent-decoded, `+` as a space.
#[must_use]
pub fn form(text: &str, max: usize) -> Pretty {
    let mut out = Out::new(max, text.len());
    let mut first = true;
    for pair in text.trim().split(['&', ';']).filter(|p| !p.is_empty()) {
        if !first {
            out.push("\n");
        }
        first = false;
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        out.push(&percent_decode(key));
        out.push(" = ");
        out.push(&percent_decode(value));
        if out.truncated {
            break;
        }
    }
    out.finish()
}

/// Form decoding: `+` is a space, `%XX` a byte; the bytes are read as UTF-8,
/// lossy. The result is at most the input's length times three.
#[must_use]
pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        let hex = |b: u8| char::from(b).to_digit(16);
        match byte {
            b'+' => out.push(b' '),
            b'%' => {
                let pair = bytes
                    .get(at + 1)
                    .copied()
                    .and_then(hex)
                    .zip(bytes.get(at + 2).copied().and_then(hex));
                if let Some((high, low)) = pair {
                    out.push(u8::try_from(high * 16 + low).unwrap_or(b'?'));
                    at += 3;
                    continue;
                }
                out.push(b'%');
            }
            _ => out.push(byte),
        }
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// HTML elements with no end tag.
const VOID: [&str; 14] = [
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

/// HTML elements whose content is not markup and is copied as it is.
const RAW_TEXT: [&str; 5] = ["script", "style", "textarea", "pre", "title"];

/// One tag per line, indented by nesting; text trimmed onto its own line.
/// HTML (`html` true) knows void elements and copies the content of
/// `script`, `style`, `textarea`, `pre` and `title` untouched.
#[must_use]
pub fn markup(text: &str, max: usize, html: bool) -> Pretty {
    let mut out = Out::new(max, text.len());
    let mut level = 0usize;
    let mut rest = text;
    let mut first = true;
    let mut line = |out: &mut Out, level: usize, s: &str| {
        if first {
            first = false;
        } else {
            out.newline(level);
        }
        out.push(s);
    };
    while !rest.is_empty() && !out.truncated {
        let Some(open) = rest.find('<') else {
            let t = rest.trim();
            if !t.is_empty() {
                line(&mut out, level, t);
            }
            break;
        };
        let t = rest[..open].trim();
        if !t.is_empty() {
            line(&mut out, level, t);
        }
        rest = &rest[open..];
        let close = tag_end(rest);
        let tag = &rest[..close];
        rest = &rest[close..];
        let name = tag_name(tag);
        let lower = name.to_ascii_lowercase();
        if tag.starts_with("</") {
            level = level.saturating_sub(1);
            line(&mut out, level, tag);
        } else if tag.starts_with("<!")
            || tag.starts_with("<?")
            || tag.ends_with("/>")
            || (html && VOID.contains(&lower.as_str()))
        {
            line(&mut out, level, tag);
        } else if html && RAW_TEXT.contains(&lower.as_str()) {
            line(&mut out, level, tag);
            let end = find_ascii_ci(rest, &format!("</{lower}"));
            let content = &rest[..end];
            if !content.trim().is_empty() {
                out.push(content);
            }
            rest = &rest[end..];
            let close = tag_end(rest);
            out.push(&rest[..close]);
            rest = &rest[close..];
        } else {
            line(&mut out, level, tag);
            level += 1;
        }
    }
    out.finish()
}

/// End of the tag starting `s` (at `<`): past its `>`, quotes respected, or
/// past `-->` for a comment, or `]]>` for CDATA. The whole rest if unclosed.
fn tag_end(s: &str) -> usize {
    for (open, close) in [("<!--", "-->"), ("<![CDATA[", "]]>")] {
        if let Some(inner) = s.strip_prefix(open) {
            return inner
                .find(close)
                .map_or(s.len(), |p| open.len() + p + close.len());
        }
    }
    let mut quote: Option<u8> = None;
    for (i, b) in s.bytes().enumerate().skip(1) {
        match (quote, b) {
            (Some(q), b) if b == q => quote = None,
            (None, b'"' | b'\'') => quote = Some(b),
            (None, b'>') => return i + 1,
            _ => {}
        }
    }
    s.len()
}

fn tag_name(tag: &str) -> &str {
    let body = tag.trim_start_matches(['<', '/']);
    let end = body
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == ':' || c == '_'))
        .unwrap_or(body.len());
    &body[..end]
}

/// Offset of `needle` (lower-case ASCII) in `haystack` ignoring ASCII case,
/// or the end.
fn find_ascii_ci(haystack: &str, needle: &str) -> usize {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return haystack.len();
    }
    (0..=h.len() - n.len())
        .find(|&i| h[i..i + n.len()].eq_ignore_ascii_case(n))
        .unwrap_or(haystack.len())
}

/// The JWT's header and payload as indented JSON, and the signature's size.
/// The signature is not checked: this is display.
#[must_use]
pub fn jwt(text: &str, max: usize) -> Pretty {
    let mut out = Out::new(max, text.len());
    let mut parts = text.trim().split('.');
    for label in ["header", "payload"] {
        out.push(label);
        out.push(": ");
        let decoded = parts
            .next()
            .and_then(|p| URL_SAFE_PAD_INDIFFERENT.decode(p).ok())
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
        match decoded {
            Some(json) => json_into(&mut out, &json),
            None => out.push("(not base64url)"),
        }
        out.push("\n");
    }
    let signature = parts.next().unwrap_or_default();
    let bytes = URL_SAFE_PAD_INDIFFERENT
        .decode(signature)
        .map_or(0, |b| b.len());
    out.push(&format!("signature: {bytes} bytes (not verified)"));
    out.finish()
}

/// Decode the base64 and indent the JSON inside.
#[must_use]
pub fn base64_json(text: &str, max: usize) -> Pretty {
    let whole = text.trim();
    let decoded = STANDARD_PAD_INDIFFERENT
        .decode(whole)
        .or_else(|_| URL_SAFE_PAD_INDIFFERENT.decode(whole));
    decoded.map_or_else(
        |_| {
            let mut out = Out::new(max, text.len());
            out.push(text);
            out.finish()
        },
        |bytes| json(&String::from_utf8_lossy(&bytes), max),
    )
}
