//! A bounded XML leaf reader: leaf elements and attributes with their paths
//! (module doc of [`super`], "Which points a request has" and "The point
//! id"). Linear in the body, never panics, never expands an entity
//! declared in a DTD (the DOCTYPE is skipped: XXE is a check's business,
//! not the extractor's).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use memchr::memmem;

pub use super::provenance::XmlStep;
use super::{MAX_POINT_VALUE, MAX_XML_DEPTH, MAX_XML_ELEMENTS};
use crate::shape::MAX_NAME;

/// A leaf element's text or an attribute's value, and where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leaf {
    /// `/a/b[2]` or `/a/b/@id`.
    pub path: String,
    /// bn-1899: the same path as structured steps of raw name bytes, whole
    /// (not cut to
    /// the name limit, no lossy UTF-8), each `[n]` counting siblings of the
    /// same raw name: what tells two leaves apart whose `path` is the same
    /// (`super::provenance`).
    pub raw: Vec<XmlStep>,
    /// The decoded text.
    pub value: String,
    /// Raw byte range in the body: an element's content between its tags,
    /// an attribute's value between its quotes. `None` for an empty
    /// element written `<a/>`.
    pub span: Option<(usize, usize)>,
}

/// What [`read`] found.
#[derive(Debug, Default)]
pub struct Read {
    /// Leaves in document order (an attribute when its element opens, an
    /// element when it closes).
    pub leaves: Vec<Leaf>,
    /// Why the reader stopped before the end, if it did.
    pub stop: Option<Stop>,
    /// A value was cut to [`MAX_POINT_VALUE`].
    pub value_cut: bool,
}

/// Why [`read`] stopped early. The leaves before are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// The document is not well formed.
    Malformed,
    /// [`MAX_XML_DEPTH`] or [`MAX_XML_ELEMENTS`].
    Limit,
    /// Another leaf would pass `max_leaves`.
    Full,
}

/// An open element.
struct Frame {
    name: String,
    path: String,
    raw: Vec<XmlStep>,
    /// How many children of each name it has had so far.
    children: BTreeMap<String, usize>,
    /// The same, by raw name.
    raw_children: BTreeMap<Vec<u8>, usize>,
    has_child: bool,
    content_start: usize,
}

/// Reads at most `max_leaves` leaves.
pub fn read(body: &[u8], max_leaves: usize) -> Read {
    let mut out = Read::default();
    let mut stack: Vec<Frame> = Vec::new();
    let mut roots: Siblings = (BTreeMap::new(), BTreeMap::new());
    let mut elements = 0usize;
    let mut at = if body.starts_with(b"\xEF\xBB\xBF") {
        3
    } else {
        0
    };
    while let Some(lt) = body.get(at..).and_then(|rest| memchr::memchr(b'<', rest)) {
        let tag = at + lt;
        let rest = &body[tag..];
        let next = if rest.starts_with(b"<?") {
            skip_past(body, tag + 2, b"?>")
        } else if rest.starts_with(b"<!--") {
            skip_past(body, tag + 4, b"-->")
        } else if rest.starts_with(b"<![CDATA[") {
            skip_past(body, tag + 9, b"]]>")
        } else if rest.starts_with(b"<!") {
            skip_declaration(body, tag + 2)
        } else if rest.starts_with(b"</") {
            close(body, tag, &mut stack, &mut out, max_leaves)
        } else {
            if stack.len() >= MAX_XML_DEPTH || elements >= MAX_XML_ELEMENTS {
                out.stop = Some(Stop::Limit);
                break;
            }
            elements += 1;
            open(body, tag, &mut stack, &mut roots, &mut out, max_leaves)
        };
        match next {
            Some(n) if out.stop.is_none() => at = n,
            Some(_) => break,
            None => {
                out.stop.get_or_insert(Stop::Malformed);
                break;
            }
        }
    }
    if !stack.is_empty() {
        out.stop.get_or_insert(Stop::Malformed);
    }
    out
}

/// The index just past `end`, searching from `from`; `None` when absent.
fn skip_past(body: &[u8], from: usize, end: &[u8]) -> Option<usize> {
    let rest = body.get(from..)?;
    memmem::find(rest, end).map(|n| from + n + end.len())
}

/// Past a `<!...>` declaration (a DOCTYPE with an internal subset in
/// brackets, quoted literals respected).
fn skip_declaration(body: &[u8], from: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    for (n, &byte) in body.get(from..)?.iter().enumerate() {
        match (quote, byte) {
            (Some(q), b) if b == q => quote = None,
            (None, b'"' | b'\'') => quote = Some(byte),
            (None, b'[') => depth += 1,
            (None, b']') => depth = depth.saturating_sub(1),
            (None, b'>') if depth == 0 => return Some(from + n + 1),
            _ => {}
        }
    }
    None
}

const fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

/// A name at `from`: bytes up to space, `/`, `>`, `=`. Cut to the
/// inventory's name limit; the raw bytes whole beside it.
fn name_at(body: &[u8], from: usize) -> (String, &[u8], usize) {
    let rest = body.get(from..).unwrap_or_default();
    let len = rest
        .iter()
        .position(|&b| is_space(b) || matches!(b, b'/' | b'>' | b'='))
        .unwrap_or(rest.len());
    let raw = &rest[..len];
    let name = String::from_utf8_lossy(raw.get(..MAX_NAME).unwrap_or(raw)).into_owned();
    (name, raw, from + len)
}

/// bn-1899: the raw path of a child named `raw_name` of the element at
/// raw path `parent` (empty for the root), counted in `siblings` by raw
/// name.
fn raw_path(
    parent: Vec<XmlStep>,
    siblings: &mut BTreeMap<Vec<u8>, usize>,
    raw_name: &[u8],
) -> Vec<XmlStep> {
    let count = siblings.entry(raw_name.to_vec()).or_default();
    *count += 1;
    let mut raw = parent;
    raw.push(XmlStep {
        name: raw_name.to_vec(),
        index: *count,
        attribute: false,
    });
    raw
}

/// Children counted by name and by raw name.
type Siblings = (BTreeMap<String, usize>, BTreeMap<Vec<u8>, usize>);

fn skip_space(body: &[u8], mut at: usize) -> usize {
    while body.get(at).is_some_and(|&b| is_space(b)) {
        at += 1;
    }
    at
}

/// A start tag at `tag`. Returns the index past it.
fn open(
    body: &[u8],
    tag: usize,
    stack: &mut Vec<Frame>,
    roots: &mut Siblings,
    out: &mut Read,
    max_leaves: usize,
) -> Option<usize> {
    let (name, raw_name, mut at) = name_at(body, tag + 1);
    if name.is_empty() {
        return None;
    }
    // Attributes: (name, raw name, value range).
    let mut attributes: Vec<(String, &[u8], usize, usize)> = Vec::new();
    let self_closing = loop {
        at = skip_space(body, at);
        match body.get(at)? {
            b'>' => break false,
            b'/' => {
                if body.get(at + 1) == Some(&b'>') {
                    at += 1;
                    break true;
                }
                return None;
            }
            _ => {}
        }
        let (attribute, raw_attribute, after) = name_at(body, at);
        if attribute.is_empty() {
            return None;
        }
        at = skip_space(body, after);
        if body.get(at) != Some(&b'=') {
            return None;
        }
        at = skip_space(body, at + 1);
        let quote = *body.get(at)?;
        if quote != b'"' && quote != b'\'' {
            return None;
        }
        let start = at + 1;
        let end = start + memchr::memchr(quote, body.get(start..)?)?;
        if !attributes.iter().any(|(a, _, _, _)| *a == attribute) {
            attributes.push((attribute, raw_attribute, start, end));
        }
        at = end + 1;
    };
    let parent_raw = stack.last().map_or_else(Vec::new, |p| p.raw.clone());
    let (siblings, raw_siblings) = match stack.last_mut() {
        Some(parent) => {
            parent.has_child = true;
            (&mut parent.children, &mut parent.raw_children)
        }
        None => (&mut roots.0, &mut roots.1),
    };
    let count = siblings.entry(name.clone()).or_default();
    *count += 1;
    let count = *count;
    let raw = raw_path(parent_raw, raw_siblings, raw_name);
    let parent_path = stack.last().map_or("", |p| p.path.as_str());
    let mut path = format!("{parent_path}/{name}");
    if count > 1 {
        let _ = write!(path, "[{count}]");
    }
    for (attribute, raw_attribute, start, end) in attributes {
        if attribute == "xmlns" || attribute.starts_with("xmlns:") {
            continue;
        }
        if out.leaves.len() >= max_leaves {
            out.stop = Some(Stop::Full);
            return Some(at + 1);
        }
        let value = decode(&body[start..end], &mut out.value_cut);
        let mut raw = raw.clone();
        raw.push(XmlStep {
            name: raw_attribute.to_vec(),
            index: 1,
            attribute: true,
        });
        out.leaves.push(Leaf {
            path: format!("{path}/@{attribute}"),
            raw,
            value,
            span: Some((start, end)),
        });
    }
    if self_closing {
        if out.leaves.len() >= max_leaves {
            out.stop = Some(Stop::Full);
        } else {
            out.leaves.push(Leaf {
                path,
                raw,
                value: String::new(),
                span: None,
            });
        }
    } else {
        stack.push(Frame {
            name,
            path,
            raw,
            children: BTreeMap::new(),
            raw_children: BTreeMap::new(),
            has_child: false,
            content_start: at + 1,
        });
    }
    Some(at + 1)
}

/// An end tag at `tag`. Returns the index past it; `None` when it does not
/// close the open element.
fn close(
    body: &[u8],
    tag: usize,
    stack: &mut Vec<Frame>,
    out: &mut Read,
    max_leaves: usize,
) -> Option<usize> {
    let (name, raw_name, after) = name_at(body, tag + 2);
    let gt = skip_space(body, after);
    if body.get(gt) != Some(&b'>') {
        return None;
    }
    let frame = stack.pop()?;
    // bn-u7mj: the end tag must name the open element byte for byte. The
    // cut, lossy `name` alone reads `<A..x>..</A..y>` (names past the
    // limit) and names differing only in invalid UTF-8 as a match.
    let open_name = frame.raw.last().map(|step| step.name.as_slice());
    if frame.name != name || open_name != Some(raw_name) {
        return None;
    }
    if !frame.has_child && out.leaves.len() >= max_leaves {
        out.stop = Some(Stop::Full);
    } else if !frame.has_child {
        let content = body.get(frame.content_start..tag).unwrap_or_default();
        let value = text(content, &mut out.value_cut);
        out.leaves.push(Leaf {
            path: frame.path,
            raw: frame.raw,
            value,
            span: Some((frame.content_start, tag)),
        });
    }
    Some(gt + 1)
}

/// A leaf's content as text: comments and processing instructions
/// dropped, CDATA as it is, the rest entity-decoded.
fn text(content: &[u8], cut: &mut bool) -> String {
    let mut raw = Vec::new();
    let mut at = 0;
    while at < content.len() && raw.len() <= MAX_POINT_VALUE {
        let rest = &content[at..];
        let Some(lt) = memchr::memchr(b'<', rest) else {
            decode_into(&mut raw, rest);
            break;
        };
        decode_into(&mut raw, &rest[..lt]);
        let tag = at + lt;
        let (open, close): (&[u8], &[u8]) = if content[tag..].starts_with(b"<![CDATA[") {
            (b"<![CDATA[", b"]]>")
        } else if content[tag..].starts_with(b"<!--") {
            (b"<!--", b"-->")
        } else {
            (b"<?", b"?>")
        };
        let inner = tag + open.len();
        let Some(end) = content.get(inner..).and_then(|r| memmem::find(r, close)) else {
            break;
        };
        if open == b"<![CDATA[" {
            raw.extend_from_slice(&content[inner..inner + end]);
        }
        at = inner + end + close.len();
    }
    finish(&raw, cut)
}

/// An attribute value, entity-decoded.
fn decode(raw: &[u8], cut: &mut bool) -> String {
    let mut out = Vec::new();
    decode_into(&mut out, raw.get(..MAX_POINT_VALUE + 1).unwrap_or(raw));
    finish(&out, cut)
}

/// Lossy UTF-8, cut to [`MAX_POINT_VALUE`] on a character boundary.
fn finish(raw: &[u8], cut: &mut bool) -> String {
    super::extract::cap(String::from_utf8_lossy(raw).into_owned(), cut)
}

/// The five predefined entities and character references decoded; any
/// other `&` kept as it is.
fn decode_into(out: &mut Vec<u8>, raw: &[u8]) {
    let mut at = 0;
    while let Some(amp) = raw.get(at..).and_then(|r| memchr::memchr(b'&', r)) {
        out.extend_from_slice(&raw[at..at + amp]);
        let from = at + amp;
        let window = &raw[from + 1..raw.len().min(from + 12)];
        let decoded = memchr::memchr(b';', window).and_then(|semi| {
            let entity = &window[..semi];
            let c = match entity {
                b"lt" => Some('<'),
                b"gt" => Some('>'),
                b"amp" => Some('&'),
                b"quot" => Some('"'),
                b"apos" => Some('\''),
                [b'#', b'x' | b'X', hex @ ..] => std::str::from_utf8(hex)
                    .ok()
                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                    .and_then(char::from_u32),
                [b'#', dec @ ..] => std::str::from_utf8(dec)
                    .ok()
                    .and_then(|d| d.parse::<u32>().ok())
                    .and_then(char::from_u32),
                _ => None,
            }?;
            Some((c, semi + 2))
        });
        if let Some((c, len)) = decoded {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            at = from + len;
        } else {
            out.push(b'&');
            at = from + 1;
        }
    }
    out.extend_from_slice(raw.get(at..).unwrap_or_default());
}
