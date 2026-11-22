//! A bounded XML reader for the planted in-band XXE: just enough of XML to
//! declare entities in an internal DTD subset and to expand them in the text
//! of a document.
//!
//! What it does with an entity:
//!
//! - `<!ENTITY a "text">` is an internal entity, replaced by `text` (once, never
//!   recursively, so no billion-laughs expansion is possible).
//! - `<!ENTITY a SYSTEM "file:///etc/passwd">` is an external entity. The
//!   "file" is looked up in the in-memory tree of [`super::sim::FILES`]; nothing
//!   on the real file system is opened, whatever the path says.
//! - Any other scheme (`http:`, `ftp:`, `php:`, `expect:` ...) is refused: this
//!   reader has no network code at all.
//! - Parameter entities (`<!ENTITY % p ...>`) are refused.
//!
//! Bounds: [`MAX_XML`] bytes of input, [`MAX_ENTITIES`] declarations,
//! [`MAX_TEXT`] bytes of output.
//!
//! Owner: bn-1pp7 (M5, notes/m5-layout.md).

use super::sim::{self, html_escape};

/// The most input bytes read.
pub const MAX_XML: usize = 16 * 1024;
/// The most entity declarations read.
pub const MAX_ENTITIES: usize = 16;
/// The most text bytes the reader produces.
pub const MAX_TEXT: usize = 4 * 1024;

/// Why a document was refused. The messages never repeat the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XmlError {
    /// Over [`MAX_XML`] bytes.
    TooLarge,
    /// No element in the document.
    NoRoot,
    /// A DOCTYPE where none is allowed.
    DoctypeRefused,
    /// A declaration this reader does not handle (parameter entities, too many
    /// entities, a malformed declaration).
    BadDeclaration,
    /// `&name;` with no declaration.
    UndeclaredEntity,
    /// An external entity with a scheme other than `file`.
    SchemeRefused,
    /// An external entity naming a file the tree does not have.
    NoSuchFile,
    /// More than [`MAX_TEXT`] bytes of output.
    TooMuchText,
}

impl XmlError {
    /// The message of the error answer.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::TooLarge => "document too large",
            Self::NoRoot => "no root element",
            Self::DoctypeRefused => {
                "DOCTYPE declarations are not allowed here (an XXE attempt would read files such as /etc/passwd)"
            }
            Self::BadDeclaration => "unsupported or malformed entity declaration",
            Self::UndeclaredEntity => "reference to an undeclared entity",
            Self::SchemeRefused => "external entity not loaded: only file: entities are resolved",
            Self::NoSuchFile => "external entity not loaded: no such file",
            Self::TooMuchText => "expanded text too large",
        }
    }
}

enum Entity {
    Text(String),
    File(String),
}

/// The text between a pair of quotes at the start of `s`, and what follows.
fn quoted(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    let q = s.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let body = &s[1..];
    let end = body.find(q)?;
    Some((&body[..end], &body[end + 1..]))
}

/// The tree path a `file:` URI names, in the form [`sim::file_at`] takes.
fn file_path(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("file:")?;
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    // `file://host/path` and `file:///path`: the path starts at the next `/`.
    let path = if rest.starts_with('/') {
        rest
    } else {
        &rest[rest.find('/')?..]
    };
    // `file:///c:/windows/win.ini`: the drive letter is not a directory.
    let path = path.trim_start_matches('/');
    let b = path.as_bytes();
    let path = if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        &path[2..]
    } else {
        path
    };
    Some(sim::resolve(&format!("/{path}")))
}

fn parse_entities(subset: &str) -> Result<Vec<(String, Entity)>, XmlError> {
    let mut out = Vec::new();
    let mut rest = subset;
    while let Some(i) = rest.find("<!ENTITY") {
        if out.len() >= MAX_ENTITIES {
            return Err(XmlError::BadDeclaration);
        }
        let decl = rest[i + "<!ENTITY".len()..].trim_start();
        if decl.starts_with('%') {
            return Err(XmlError::BadDeclaration);
        }
        let name_len = decl
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
            .unwrap_or(decl.len());
        if name_len == 0 {
            return Err(XmlError::BadDeclaration);
        }
        let (name, tail) = decl.split_at(name_len);
        let tail = tail.trim_start();
        let (entity, after) = if let Some(t) = tail.strip_prefix("SYSTEM") {
            let (uri, after) = quoted(t).ok_or(XmlError::BadDeclaration)?;
            let path = file_path(uri).ok_or(XmlError::SchemeRefused)?;
            (Entity::File(path), after)
        } else {
            let (value, after) = quoted(tail).ok_or(XmlError::BadDeclaration)?;
            (Entity::Text(value.to_owned()), after)
        };
        out.push((name.to_owned(), entity));
        rest = after;
    }
    Ok(out)
}

/// Split a document into its internal subset and the part after the DOCTYPE.
fn split_doctype(doc: &str) -> Option<(&str, &str)> {
    let lower = doc.to_ascii_lowercase();
    let at = lower.find("<!doctype")?;
    let head = &doc[at..];
    let first_gt = head.find('>').unwrap_or(head.len());
    let (subset, after) = head.find('[').filter(|o| *o < first_gt).map_or_else(
        || {
            let gt = head.find('>').map_or(head.len(), |i| i + 1);
            ("", &head[gt..])
        },
        |open| {
            let close = head.find("]>").unwrap_or(head.len());
            let after = head.get(close + 2..).unwrap_or("");
            (head.get(open + 1..close).unwrap_or(""), after)
        },
    );
    Some((subset, after))
}

/// Read `body` and give the text content of the document with entities
/// expanded. `allow_dtd` is whether a DOCTYPE is accepted at all: the planted
/// endpoint accepts it, its control refuses it.
///
/// # Errors
/// [`XmlError`], see its variants.
pub fn read(body: &[u8], allow_dtd: bool) -> Result<String, XmlError> {
    if body.len() > MAX_XML {
        return Err(XmlError::TooLarge);
    }
    let doc = String::from_utf8_lossy(body);
    let (entities, content): (Vec<(String, Entity)>, &str) = match split_doctype(&doc) {
        Some(_) if !allow_dtd => return Err(XmlError::DoctypeRefused),
        Some((subset, after)) => (parse_entities(subset)?, after),
        None => (Vec::new(), &doc[..]),
    };
    let mut out = String::new();
    let mut seen_element = false;
    let mut rest = content;
    while !rest.is_empty() {
        if let Some(r) = rest.strip_prefix("<!--") {
            rest = r.find("-->").map_or("", |i| &r[i + 3..]);
        } else if let Some(r) = rest.strip_prefix("<?") {
            rest = r.find("?>").map_or("", |i| &r[i + 2..]);
        } else if let Some(r) = rest.strip_prefix('<') {
            seen_element |= !r.starts_with('/');
            rest = r.find('>').map_or("", |i| &r[i + 1..]);
        } else {
            let end = rest.find('<').unwrap_or(rest.len());
            expand_text(&rest[..end], &entities, &mut out)?;
            rest = &rest[end..];
        }
        if out.len() > MAX_TEXT {
            return Err(XmlError::TooMuchText);
        }
    }
    if seen_element {
        Ok(out.trim().to_owned())
    } else {
        Err(XmlError::NoRoot)
    }
}

fn expand_text(
    text: &str,
    entities: &[(String, Entity)],
    out: &mut String,
) -> Result<(), XmlError> {
    let mut rest = text;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let Some(semi) = after.find(';').filter(|s| *s <= 64) else {
            out.push('&');
            rest = after;
            continue;
        };
        let name = &after[..semi];
        match name {
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "amp" => out.push('&'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => match entities.iter().find(|(n, _)| n == name) {
                Some((_, Entity::Text(t))) => out.push_str(t),
                Some((_, Entity::File(path))) => {
                    out.push_str(sim::file_at(path).ok_or(XmlError::NoSuchFile)?);
                }
                None => return Err(XmlError::UndeclaredEntity),
            },
        }
        if out.len() > MAX_TEXT {
            return Err(XmlError::TooMuchText);
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(())
}

/// The answer document for text read from a request.
#[must_use]
pub fn answer(text: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<result><text>{}</text></result>\n",
        html_escape(text)
    )
}

/// The answer document for a refusal.
#[must_use]
pub fn error_answer(e: XmlError) -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<error>{}</error>\n",
        html_escape(e.message())
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(entity: &str, body: &str) -> String {
        format!("<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY {entity}>]><r>{body}</r>")
    }

    #[test]
    fn a_file_entity_is_read_from_the_tree() {
        let d = doc("x SYSTEM \"file:///etc/passwd\"", "&x;");
        assert_eq!(
            read(d.as_bytes(), true).expect("read"),
            sim::FAKE_PASSWD.trim()
        );
        let d = doc("x SYSTEM \"file:///c:/windows/win.ini\"", "a&x;b");
        assert!(read(d.as_bytes(), true).expect("read").contains("[fonts]"));
        let d = doc("x SYSTEM 'file://localhost/etc/hostname'", "&x;");
        assert_eq!(read(d.as_bytes(), true).expect("read"), "testbed");
    }

    #[test]
    fn an_internal_entity_is_replaced_once() {
        let d = doc("x \"hello\"", "[&x;] &lt;&amp;&gt;");
        assert_eq!(read(d.as_bytes(), true).expect("read"), "[hello] <&>");
        // A reference inside an entity value is not expanded again.
        let d = "<!DOCTYPE r [<!ENTITY a \"&b;\"><!ENTITY b \"x\">]><r>&a;</r>";
        assert_eq!(read(d.as_bytes(), true).expect("read"), "&b;");
    }

    #[test]
    fn refusals_do_not_depend_on_what_the_input_says() {
        for (d, want) in [
            (
                doc("x SYSTEM \"http://127.0.0.1:1/\"", "&x;"),
                XmlError::SchemeRefused,
            ),
            (
                doc("x SYSTEM \"ftp://example.invalid/\"", "&x;"),
                XmlError::SchemeRefused,
            ),
            (
                doc("x SYSTEM \"file:///etc/shadow\"", "&x;"),
                XmlError::NoSuchFile,
            ),
            (doc("% p \"v\"", "x"), XmlError::BadDeclaration),
            (doc("x \"v\"", "&y;"), XmlError::UndeclaredEntity),
            (doc("x \"v", "x"), XmlError::BadDeclaration),
        ] {
            assert_eq!(read(d.as_bytes(), true), Err(want), "{d}");
        }
        assert_eq!(
            read(b"<!DOCTYPE r><r/>", false),
            Err(XmlError::DoctypeRefused)
        );
        assert_eq!(read(b"no elements", true), Err(XmlError::NoRoot));
        assert_eq!(
            read(&vec![b'a'; MAX_XML + 1], true),
            Err(XmlError::TooLarge)
        );
    }

    #[test]
    fn the_reader_is_bounded() {
        let mut many = String::new();
        for i in 0..=MAX_ENTITIES {
            std::fmt::Write::write_fmt(&mut many, format_args!("<!ENTITY e{i} \"v\">"))
                .expect("string");
        }
        let d = format!("<!DOCTYPE r [{many}]><r/>");
        assert_eq!(read(d.as_bytes(), true), Err(XmlError::BadDeclaration));
        // A pile of references to one big value stops at the text bound.
        let big = "z".repeat(1_000);
        let refs = "&v;".repeat(100);
        let d = format!("<!DOCTYPE r [<!ENTITY v \"{big}\">]><r>{refs}</r>");
        assert_eq!(read(d.as_bytes(), true), Err(XmlError::TooMuchText));
        // Unclosed things end the document, never loop or panic.
        for hostile in [
            "<!--",
            "<?",
            "<r",
            "&",
            "&;",
            "<!DOCTYPE r [",
            "<!DOCTYPE",
            "<r>&amp",
        ] {
            let _ = read(hostile.as_bytes(), true);
        }
    }

    #[test]
    fn answers_are_escaped() {
        assert_eq!(
            answer("a<b>&"),
            "<?xml version=\"1.0\"?>\n<result><text>a&lt;b&gt;&amp;</text></result>\n"
        );
        assert!(error_answer(XmlError::SchemeRefused).contains("<error>"));
    }
}
