//! Detection table: JSON, form, multipart, XML, HTML, JWT, base64-wrapped
//! JSON, GraphQL (operation name), images by magic number, binary.
//!
//! Order of the checks, first match wins:
//!
//! 1. empty body;
//! 2. image and binary magic numbers (skipped after a text BOM);
//! 3. binary by content: a NUL, or more than 1 in 20 control characters, in
//!    the window's text;
//! 4. JWT, then JSON (and GraphQL inside it), then markup (HTML before XML),
//!    then multipart, then base64-wrapped JSON, then a bare GraphQL document,
//!    then a form;
//! 5. the declared type where the content does not contradict it (a form
//!    declared and the bytes fit a form, HTML declared and the text is
//!    plain);
//! 6. text.
//!
//! JSON is checked with a linear scanner that keeps only a stack of open
//! brackets (bounded by the window); it accepts a valid prefix when the body
//! is longer than the window. `serde_json` is used only for a GraphQL request
//! body that fits the window, to read `query` and `operationName`.
//!
//! Owner: bn-3tf.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_PAD_INDIFFERENT, URL_SAFE_PAD_INDIFFERENT};

use super::charset::{Charset, bom, decode_text};
use super::{ImageFormat, Kind, SNIFF_WINDOW, Sniff};
use crate::codec_text::{CodecError, jwt};
use crate::flow::Headers;

/// The longest JWT or base64 body looked at.
const MAX_TOKEN: usize = 16 * 1024;

/// How far into a document its `charset` declaration is looked for (WHATWG
/// prescan uses 1024 bytes).
const CHARSET_PRESCAN: usize = 1024;

/// The longest GraphQL operation name kept.
const MAX_OPERATION_NAME: usize = 128;

/// A parsed `Content-Type`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentType {
    /// `type/subtype`, lower case.
    pub essence: String,
    /// The `charset` parameter, if any.
    pub charset: Option<String>,
    /// The `boundary` parameter, if there is exactly one that is not empty
    /// and not over 200 bytes.
    pub boundary: Option<String>,
    /// The value was longer than [`MAX_CONTENT_TYPE`] and was cut, so a
    /// parameter (a `boundary`, a second `boundary`) may have been lost.
    pub cut: bool,
    /// The parameters could not be read with certainty: an unterminated
    /// quote, or a `boundary` that is repeated, empty or over 200 bytes.
    pub malformed: bool,
    /// The `charset` is repeated, or names an encoding other than UTF-8,
    /// US-ASCII or ISO-8859-1 (any case; a quoted value is unquoted): a body
    /// in it cannot be read as the ASCII text the scanners expect.
    pub charset_doubt: bool,
}

/// Whether `text` is a non-empty RFC 9110 token.
fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// How much of a `Content-Type` value is read.
pub const MAX_CONTENT_TYPE: usize = 256;

/// Parse a `Content-Type` value. `None` when it is not text or has no
/// `type/subtype`.
///
/// Values are cut at [`MAX_CONTENT_TYPE`] bytes, which no real type reaches;
/// [`ContentType::cut`] says so, so a caller that needs the whole header can
/// tell. Parameters are read as a list (exact names, quoted strings), not
/// searched for as text.
#[must_use]
pub fn parse_content_type(value: &[u8]) -> Option<ContentType> {
    let cut = value.len() > MAX_CONTENT_TYPE;
    let window = value.get(..MAX_CONTENT_TYPE).unwrap_or(value);
    let value = match std::str::from_utf8(window) {
        Ok(text) => text,
        // A character split by the cut is not an error: read what is whole.
        Err(e) if cut && e.error_len().is_none() => {
            std::str::from_utf8(&window[..e.valid_up_to()]).ok()?
        }
        Err(_) => return None,
    };
    let essence = value.split(';').next()?.trim().to_ascii_lowercase();
    let (kind, sub) = essence.split_once('/')?;
    // `type/subtype`, each a non-empty RFC 9110 token: no second `/`, no
    // white space, no `,` or quote.
    if !is_token(kind) || !is_token(sub) {
        return None;
    }
    // One parse of the parameters. A comma anywhere in the field is a list a
    // recipient may split (bn-26rd, review th-cvsov5): malformed.
    let params = crate::multipart::content_type_params(value);
    let (boundary, charsets) = match params {
        Ok(params) => {
            let charsets: Vec<String> = params
                .iter()
                .filter(|(k, _)| k == "charset")
                .map(|(_, v)| v.clone())
                .collect();
            (crate::multipart::boundary_of(params), charsets)
        }
        Err(e) => (Err(e), Vec::new()),
    };
    let malformed = boundary.is_err() || value.contains(',');
    let boundary = boundary.ok().flatten();
    let charset_doubt = charsets.len() > 1
        || charsets
            .first()
            .is_some_and(|c| !ASCII_COMPATIBLE.contains(&c.trim().to_ascii_lowercase().as_str()));
    Some(ContentType {
        essence,
        charset: charsets.into_iter().next(),
        boundary,
        cut,
        malformed,
        charset_doubt,
    })
}

/// What a request or response body is read as, by the one gate
/// [`readable_body`] (bn-26rd, reviews th-cvsov5 and th-35gk5r).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Readable {
    /// No `Content-Type` field: the content decides, where a consumer lets it.
    Absent,
    /// Exactly `application/x-www-form-urlencoded`.
    Form,
    /// Exactly `application/json` or `+json`.
    Json,
    /// Exactly `text/html`.
    Html,
    /// Exactly `application/xml`, `text/xml`, or a `+xml` type other than
    /// `application/xhtml+xml` (bn-2k90).
    Xml,
    /// Exactly `multipart/form-data`: its `boundary` parameter, `None` when
    /// it has no usable one.
    Multipart(String),
    /// Any other well-formed type: its `type/subtype`, lower case.
    Other(String),
}

/// The body cannot be proven to be read the way a recipient reads it: no
/// format is picked, a writer refuses, a redactor masks, analysis is cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Doubt;

/// The one gate every consumer of a message body goes through. `content_types`
/// are all the `Content-Type` field values, in order.
///
/// It is [`Doubt`] when there are two fields or a comma in one; when the one
/// value does not parse, is cut, has a malformed parameter list or more than
/// 32 parameters; or when [`encoding_doubtful`] says the body (with the
/// declared charset) may not be the ASCII-compatible text the scanners read:
/// a repeated or non-ASCII charset, a UTF-16/32 BOM, wide text, a NUL in a
/// text type, or an XML declaration in another encoding. Otherwise it gives
/// the exact type. A multipart type is read on the strictest reading
/// ([`crate::multipart::strict_multipart_boundary`]).
///
/// # Errors
///
/// [`Doubt`], as above.
pub fn readable_body(content_types: &[&[u8]], body: &[u8]) -> Result<Readable, Doubt> {
    if crate::multipart::content_type_ambiguous(content_types.iter().copied()) {
        return Err(Doubt);
    }
    let Some(value) = content_types.first() else {
        return if encoding_doubtful(None, body) {
            Err(Doubt)
        } else {
            Ok(Readable::Absent)
        };
    };
    let ct = parse_content_type(value).ok_or(Doubt)?;
    if ct.cut || ct.malformed || encoding_doubtful(Some(&ct), body) {
        return Err(Doubt);
    }
    Ok(match ct.essence.as_str() {
        "application/x-www-form-urlencoded" => Readable::Form,
        "multipart/form-data" => {
            let text = std::str::from_utf8(value).map_err(|_| Doubt)?;
            Readable::Multipart(
                crate::multipart::strict_multipart_boundary(text).map_err(|_| Doubt)?,
            )
        }
        "application/json" => Readable::Json,
        e if e.strip_suffix("+json").is_some_and(|p| !p.ends_with('/')) => Readable::Json,
        "text/html" => Readable::Html,
        "application/xml" | "text/xml" => Readable::Xml,
        "application/xhtml+xml" => Readable::Other(ct.essence),
        e if e.strip_suffix("+xml").is_some_and(|p| !p.ends_with('/')) => Readable::Xml,
        _ => Readable::Other(ct.essence),
    })
}

/// Charsets whose bytes the ASCII scanners read as they are.
const ASCII_COMPATIBLE: &[&str] = &["utf-8", "utf8", "us-ascii", "ascii", "iso-8859-1"];

/// Whether a body may be in an encoding the byte scanners cannot read
/// (bn-26rd, review th-1w24fk).
///
/// That is so when the `Content-Type` declares a charset outside
/// [`ASCII_COMPATIBLE`] (or two); the body starts with a UTF-16 or UTF-32
/// byte order mark; a text, XML, JSON or form body (or one with no type)
/// holds a NUL byte; or an XML declaration names an encoding outside the
/// list. Redaction masks such a body whole and shape analysis is cut.
#[must_use]
pub fn encoding_doubtful(ct: Option<&ContentType>, body: &[u8]) -> bool {
    if ct.is_some_and(|c| c.charset_doubt) {
        return true;
    }
    if body.starts_with(&[0xff, 0xfe])
        || body.starts_with(&[0xfe, 0xff])
        || body.starts_with(&[0, 0, 0xfe, 0xff])
    {
        return true;
    }
    // No type: binary data may hold NULs; wide text may not. A declared text,
    // XML, JSON or form body is text, so a NUL is another encoding.
    // Wide text (UTF-16 or UTF-32, either byte order, no BOM) under any type
    // or none (th-19tiyf).
    let wide_or_nul = looks_wide(body)
        || ct.is_some_and(|c| {
            let e = c.essence.as_str();
            let textual = e.starts_with("text/")
                || e.contains("xml")
                || e.contains("json")
                || e == "application/x-www-form-urlencoded";
            textual && memchr::memchr(0, body).is_some()
        });
    if wide_or_nul {
        return true;
    }
    xml_declaration_doubtful(body)
}

/// Whether the start of an untyped body looks like UTF-16 or UTF-32 text: a
/// third or more of its bytes are NUL, all at the same position modulo 2.
/// Binary data with a few NULs does not.
fn looks_wide(body: &[u8]) -> bool {
    let head = body.get(..body.len().min(256)).unwrap_or(body);
    let nuls: Vec<usize> = head
        .iter()
        .enumerate()
        .filter_map(|(i, &b)| (b == 0).then_some(i))
        .collect();
    if head.len() < 4 || nuls.len() * 3 < head.len() {
        return false;
    }
    // UTF-16: every other byte; UTF-32: three of four.
    nuls.iter().all(|i| i % 2 == nuls[0] % 2) || nuls.len() * 5 >= head.len() * 3
}

/// `<?xml version="1.0" encoding="utf-16"?>` at the start of the body, with
/// an encoding outside [`ASCII_COMPATIBLE`].
fn xml_declaration_doubtful(body: &[u8]) -> bool {
    let head = body.get(..body.len().min(512)).unwrap_or(body);
    let head = head.trim_ascii_start();
    if !head
        .get(..5)
        .is_some_and(|h| h.eq_ignore_ascii_case(b"<?xml"))
    {
        return false;
    }
    let end = memchr::memmem::find(head, b"?>").unwrap_or(head.len());
    let decl = String::from_utf8_lossy(&head[..end]).to_ascii_lowercase();
    let Some(at) = decl.find("encoding") else {
        return false;
    };
    let rest = decl[at + "encoding".len()..].trim_start();
    let Some(rest) = rest.strip_prefix('=') else {
        return true;
    };
    let rest = rest.trim_start();
    let Some(quote) = rest.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
        return true;
    };
    let value = rest[1..].split(quote).next().unwrap_or_default();
    !ASCII_COMPATIBLE.contains(&value.trim())
}

/// Whether a browser may render the body of a message with these headers as
/// HTML: any type that any of its `Content-Type` fields names is `text/html` or
/// `application/xhtml+xml` (bn-fgdv8).
///
/// Of a list (`text/plain, text/html`) or of several fields a browser takes the
/// last type it can read (WHATWG Fetch, "extract a MIME type"), others the
/// first. So a caller looks at a page too many rather than at one too few.
/// Quoted text goes by as a whole: `text/plain; note="a, text/html"` is no page,
/// and a quote that nothing closes takes the rest of its field.
///
/// `media_type.html` of the bundled checks (`media-type.lua` in teapot-lua)
/// answers the same question; one table of cases there tests both. How a body
/// is *read* is [`readable_body`]'s to say, which takes one plain type or none.
#[must_use]
pub fn may_render_html(headers: &Headers) -> bool {
    headers.get_all(b"content-type").any(names_html)
}

/// Whether a member of the list in `field` is a type of HTML.
fn names_html(field: &[u8]) -> bool {
    // The blanks of a pattern's `\s`, a vertical tab among them.
    let blank = |b: &u8| b.is_ascii_whitespace() || *b == 0x0b;
    let mut rest = Some(field);
    while let Some(list) = rest {
        let start = list.iter().position(|b| !blank(b)).unwrap_or(list.len());
        let named = list[start..]
            .split(|b| matches!(b, b';' | b',') || blank(b))
            .next()
            .unwrap_or_default();
        if named.eq_ignore_ascii_case(b"text/html")
            || named.eq_ignore_ascii_case(b"application/xhtml+xml")
        {
            return true;
        }
        rest = after_comma(list);
    }
    false
}

/// What stands behind the first comma of `list` that is not in quoted text.
fn after_comma(list: &[u8]) -> Option<&[u8]> {
    let mut quoted = false;
    let mut bytes = list.iter().enumerate();
    while let Some((at, b)) = bytes.next() {
        match b {
            b'"' => quoted = !quoted,
            b'\\' if quoted => {
                bytes.next();
            }
            b',' if !quoted => return list.get(at + 1..),
            _ => {}
        }
    }
    None
}

/// The kind a `Content-Type` alone claims.
fn declared_kind(ct: &ContentType) -> Option<Kind> {
    let essence = ct.essence.as_str();
    let (top, sub) = essence.split_once('/').unwrap_or((essence, ""));
    let kind = match (top, sub) {
        ("application", "octet-stream") | (_, "*") => return None,
        ("application", "x-www-form-urlencoded") => Kind::Form,
        ("multipart", _) => Kind::Multipart {
            boundary: ct.boundary.clone(),
        },
        ("text", "html") | ("application", "xhtml+xml") => Kind::Html,
        ("application" | "text", "xml") => Kind::Xml,
        ("application", "jwt") => Kind::Jwt,
        ("application", "graphql") => Kind::GraphQl {
            operation_type: None,
            operation_name: None,
        },
        ("application" | "text", "json") => Kind::Json,
        (_, s) if s.ends_with("+json") => Kind::Json,
        (_, s) if s.ends_with("+xml") => Kind::Xml,
        ("image", s) => Kind::Image {
            format: image_subtype(s),
        },
        ("text", _)
        | ("application", "javascript" | "x-javascript" | "ecmascript" | "x-ndjson") => Kind::Text,
        _ => Kind::Binary,
    };
    Some(kind)
}

fn image_subtype(sub: &str) -> ImageFormat {
    match sub {
        "png" | "apng" => ImageFormat::Png,
        "jpeg" | "jpg" | "pjpeg" => ImageFormat::Jpeg,
        "gif" => ImageFormat::Gif,
        "webp" => ImageFormat::Webp,
        "bmp" | "x-bmp" | "x-ms-bmp" => ImageFormat::Bmp,
        "x-icon" | "vnd.microsoft.icon" => ImageFormat::Ico,
        "avif" => ImageFormat::Avif,
        "heic" | "heif" => ImageFormat::Heic,
        "tiff" => ImageFormat::Tiff,
        _ => ImageFormat::Other,
    }
}

/// What magic numbers say.
enum Magic {
    Image(ImageFormat),
    Binary,
}

fn magic(bytes: &[u8]) -> Option<Magic> {
    use ImageFormat as I;
    let starts = |m: &[u8]| bytes.starts_with(m);
    let image = if starts(b"\x89PNG\r\n\x1a\n") {
        I::Png
    } else if starts(b"\xFF\xD8\xFF") {
        I::Jpeg
    } else if starts(b"GIF87a") || starts(b"GIF89a") {
        I::Gif
    } else if starts(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        I::Webp
    } else if starts(b"BM") && bytes.get(6..10) == Some(&[0, 0, 0, 0]) {
        I::Bmp
    } else if starts(b"\0\0\x01\0") || starts(b"\0\0\x02\0") {
        I::Ico
    } else if starts(b"II*\0") || starts(b"MM\0*") {
        I::Tiff
    } else if bytes.get(4..8) == Some(b"ftyp") {
        match bytes.get(8..12) {
            Some(b"avif" | b"avis") => I::Avif,
            Some(b"heic" | b"heix" | b"heim" | b"heis" | b"mif1" | b"msf1") => I::Heic,
            _ => return Some(Magic::Binary),
        }
    } else {
        const BINARY: [&[u8]; 14] = [
            b"%PDF-",
            b"PK\x03\x04",
            b"\x1f\x8b",
            b"\x28\xb5\x2f\xfd",
            b"\0asm",
            b"wOFF",
            b"wOF2",
            b"OTTO",
            b"\0\x01\0\0",
            b"OggS",
            b"ID3",
            b"fLaC",
            b"\x1a\x45\xdf\xa3",
            b"\x7fELF",
        ];
        return BINARY.iter().any(|m| starts(m)).then_some(Magic::Binary);
    };
    Some(Magic::Image(image))
}

/// True when decoded text looks binary: a NUL, or more than 1 in 20
/// characters a control character other than whitespace and ESC.
fn looks_binary(text: &str) -> bool {
    let mut total = 0usize;
    let mut control = 0usize;
    for c in text.chars() {
        total += 1;
        match c {
            '\0' => return true,
            '\t' | '\n' | '\r' | '\x0c' | '\x1b' => {}
            c if c.is_control() || c == char::REPLACEMENT_CHARACTER => control += 1,
            _ => {}
        }
    }
    control * 20 > total
}

/// Classify a body (already content-decoded) from its declared
/// `Content-Type` and at most [`SNIFF_WINDOW`] of its bytes.
#[must_use]
pub fn sniff(content_type: Option<&[u8]>, body: &[u8]) -> Sniff {
    let ct = content_type.and_then(parse_content_type);
    let declared = ct.as_ref().and_then(declared_kind);
    let partial = body.len() > SNIFF_WINDOW;
    let window = body.get(..SNIFF_WINDOW).unwrap_or(body);
    let verdict = |kind: Kind, charset: Option<Charset>, bom_len: usize| Sniff {
        kind,
        declared: declared.clone(),
        charset,
        bom_len,
        partial,
    };
    if body.is_empty() {
        return verdict(Kind::Empty, None, 0);
    }
    let bom = bom(window);
    if bom.is_none() {
        match magic(window) {
            Some(Magic::Image(format)) => return verdict(Kind::Image { format }, None, 0),
            Some(Magic::Binary) => return verdict(Kind::Binary, None, 0),
            None => {}
        }
    }
    let bom_len = bom.as_ref().map_or(0, |(_, len)| *len);
    let bytes = &window[bom_len..];
    let header_charset = ct
        .as_ref()
        .and_then(|c| c.charset.as_deref())
        .map(Charset::from_label);
    let mut charset = bom
        .map(|(charset, _)| charset)
        .or(header_charset)
        .unwrap_or_else(|| guess_charset(bytes));
    // A text window is at most 3 bytes of UTF-8 per input byte.
    let mut text = decode_text(bytes, &charset, 3 * SNIFF_WINDOW).text;
    if looks_binary(&text) {
        return verdict(Kind::Binary, None, 0);
    }
    let kind = classify(&text, partial, ct.as_ref(), declared.as_ref());
    // A document's own declaration counts only when nothing stronger spoke.
    if matches!(kind, Kind::Html | Kind::Xml)
        && bom_len == 0
        && header_charset_absent(ct.as_ref())
        && let Some(declared_charset) = document_charset(bytes)
        && declared_charset != charset
        && !matches!(declared_charset, Charset::Utf16Le | Charset::Utf16Be)
    {
        charset = declared_charset;
        text = decode_text(bytes, &charset, 3 * SNIFF_WINDOW).text;
        if looks_binary(&text) {
            return verdict(Kind::Binary, None, 0);
        }
    }
    verdict(kind, Some(charset), bom_len)
}

fn header_charset_absent(ct: Option<&ContentType>) -> bool {
    ct.is_none_or(|c| c.charset.is_none())
}

/// With nothing declared: UTF-8 if the bytes are UTF-8 (a character cut by
/// the window's end is allowed), else windows-1252, which decodes any byte.
const fn guess_charset(bytes: &[u8]) -> Charset {
    match std::str::from_utf8(bytes) {
        Ok(_) => Charset::Utf8,
        Err(e) if e.error_len().is_none() => Charset::Utf8,
        Err(_) => Charset::Windows1252,
    }
}

/// A `charset` an HTML `<meta>` or an XML declaration names in the first
/// 1024 bytes.
fn document_charset(bytes: &[u8]) -> Option<Charset> {
    let head = bytes
        .get(..CHARSET_PRESCAN)
        .unwrap_or(bytes)
        .to_ascii_lowercase();
    let label_at = |at: usize| {
        let rest = &head[at..];
        let rest = rest
            .strip_prefix(b"\"")
            .or_else(|| rest.strip_prefix(b"'"))
            .unwrap_or(rest);
        let end = rest
            .iter()
            .position(|&b| !(b.is_ascii_alphanumeric() || b"-_.:".contains(&b)))
            .unwrap_or(rest.len());
        let label = std::str::from_utf8(&rest[..end]).ok()?;
        (!label.is_empty()).then(|| Charset::from_label(label))
    };
    if head.starts_with(b"<?xml") {
        let decl_end = find(&head, b"?>").unwrap_or(head.len());
        let decl = &head[..decl_end];
        let at = find(decl, b"encoding")?;
        let eq = at + 8 + decl[at + 8..].iter().position(|&b| b == b'=')?;
        let value = eq
            + 1
            + decl[eq + 1..]
                .iter()
                .position(|b| !b.is_ascii_whitespace())?;
        return label_at(value);
    }
    let mut from = 0;
    while let Some(meta) = find(&head[from..], b"<meta") {
        let start = from + meta;
        let end = head[start..]
            .iter()
            .position(|&b| b == b'>')
            .map_or(head.len(), |e| start + e);
        if let Some(at) = find(&head[start..end], b"charset=") {
            return label_at(start + at + 8);
        }
        from = end;
    }
    None
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(haystack, needle)
}

/// The content checks, in order.
fn classify(text: &str, partial: bool, ct: Option<&ContentType>, declared: Option<&Kind>) -> Kind {
    let trimmed = text.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let whole = text.trim_matches(|c: char| c.is_ascii_whitespace());
    if !partial && is_jwt(whole) {
        return Kind::Jwt;
    }
    if trimmed.starts_with(['{', '[']) {
        match scan_json(trimmed.as_bytes()) {
            JsonScan::Complete => return graphql_in_json(whole, partial).unwrap_or(Kind::Json),
            JsonScan::Prefix if partial => return Kind::Json,
            _ => {}
        }
    }
    if let Some(kind) = markup(trimmed) {
        return kind;
    }
    let boundary = ct.and_then(|c| c.boundary.as_deref());
    if let Some(kind) = multipart(text, boundary) {
        return kind;
    }
    if !partial && is_base64_json(whole) {
        return Kind::Base64Json;
    }
    let declared_graphql = matches!(declared, Some(Kind::GraphQl { .. }));
    if let Some(kind) = bare_graphql(trimmed, declared_graphql) {
        return kind;
    }
    if is_form(whole, false) {
        return Kind::Form;
    }
    match declared {
        Some(Kind::Form) if is_form(whole, true) => Kind::Form,
        Some(Kind::Html) => Kind::Html,
        _ => Kind::Text,
    }
}

// ---- JSON -------------------------------------------------------------------

/// What [`scan_json`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonScan {
    /// One complete JSON value, with only whitespace after it.
    Complete,
    /// Valid so far, but the input ended inside the value.
    Prefix,
    /// Not JSON.
    Invalid,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect {
    Value,
    ValueOrClose,
    KeyOrClose,
    Key,
    Colon,
    CommaOrClose,
    End,
}

/// Check JSON grammar (RFC 8259) in one pass. Memory is one byte per open
/// bracket; no recursion, so any depth is safe.
#[must_use]
pub fn scan_json(input: &[u8]) -> JsonScan {
    let mut stack: Vec<u8> = Vec::new();
    let mut expect = Expect::Value;
    let mut at = 0usize;
    loop {
        while input
            .get(at)
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        {
            at += 1;
        }
        let Some(&byte) = input.get(at) else {
            return if expect == Expect::End {
                JsonScan::Complete
            } else {
                JsonScan::Prefix
            };
        };
        let after_value = |stack: &Vec<u8>| {
            if stack.is_empty() {
                Expect::End
            } else {
                Expect::CommaOrClose
            }
        };
        match expect {
            Expect::Colon if byte == b':' => {
                at += 1;
                expect = Expect::Value;
            }
            Expect::End | Expect::Colon => return JsonScan::Invalid,
            Expect::KeyOrClose | Expect::Key => {
                if byte == b'}' && expect == Expect::KeyOrClose {
                    stack.pop();
                    at += 1;
                    expect = after_value(&stack);
                } else if byte == b'"' {
                    match scan_string(input, at) {
                        Step::Next(next) => at = next,
                        Step::End => return JsonScan::Prefix,
                        Step::Bad => return JsonScan::Invalid,
                    }
                    expect = Expect::Colon;
                } else {
                    return JsonScan::Invalid;
                }
            }
            Expect::CommaOrClose => {
                let top = stack.last().copied();
                match (byte, top) {
                    (b',', Some(b'{')) => expect = Expect::Key,
                    (b',', Some(b'[')) => expect = Expect::Value,
                    (b'}', Some(b'{')) | (b']', Some(b'[')) => {
                        stack.pop();
                        expect = after_value(&stack);
                    }
                    _ => return JsonScan::Invalid,
                }
                at += 1;
            }
            Expect::Value | Expect::ValueOrClose => {
                if byte == b']' && expect == Expect::ValueOrClose {
                    stack.pop();
                    at += 1;
                    expect = after_value(&stack);
                    continue;
                }
                let step = match byte {
                    b'{' | b'[' => {
                        stack.push(byte);
                        at += 1;
                        expect = if byte == b'{' {
                            Expect::KeyOrClose
                        } else {
                            Expect::ValueOrClose
                        };
                        continue;
                    }
                    b'"' => scan_string(input, at),
                    b'-' | b'0'..=b'9' => scan_number(input, at),
                    b't' => scan_literal(input, at, b"true"),
                    b'f' => scan_literal(input, at, b"false"),
                    b'n' => scan_literal(input, at, b"null"),
                    _ => Step::Bad,
                };
                match step {
                    Step::Next(next) => at = next,
                    Step::End => return JsonScan::Prefix,
                    Step::Bad => return JsonScan::Invalid,
                }
                expect = after_value(&stack);
            }
        }
    }
}

/// One token's scan: the offset after it, the input ended inside it, or bad.
enum Step {
    Next(usize),
    End,
    Bad,
}

fn scan_string(input: &[u8], start: usize) -> Step {
    let mut at = start + 1;
    loop {
        let Some(&byte) = input.get(at) else {
            return Step::End;
        };
        match byte {
            b'"' => return Step::Next(at + 1),
            b'\\' => {
                let Some(&escape) = input.get(at + 1) else {
                    return Step::End;
                };
                match escape {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => at += 2,
                    b'u' => {
                        for i in 0..4 {
                            match input.get(at + 2 + i) {
                                None => return Step::End,
                                Some(h) if h.is_ascii_hexdigit() => {}
                                Some(_) => return Step::Bad,
                            }
                        }
                        at += 6;
                    }
                    _ => return Step::Bad,
                }
            }
            0..0x20 => return Step::Bad,
            _ => at += 1,
        }
    }
}

fn scan_number(input: &[u8], start: usize) -> Step {
    let mut at = start;
    let digits = |at: &mut usize| {
        let from = *at;
        while input.get(*at).is_some_and(u8::is_ascii_digit) {
            *at += 1;
        }
        *at - from
    };
    if input.get(at) == Some(&b'-') {
        at += 1;
    }
    match input.get(at) {
        None => return Step::End,
        Some(b'0') => at += 1,
        Some(b'1'..=b'9') => {
            digits(&mut at);
        }
        Some(_) => return Step::Bad,
    }
    if input.get(at) == Some(&b'.') {
        at += 1;
        if digits(&mut at) == 0 {
            return if at == input.len() {
                Step::End
            } else {
                Step::Bad
            };
        }
    }
    if matches!(input.get(at), Some(b'e' | b'E')) {
        at += 1;
        if matches!(input.get(at), Some(b'+' | b'-')) {
            at += 1;
        }
        if digits(&mut at) == 0 {
            return if at == input.len() {
                Step::End
            } else {
                Step::Bad
            };
        }
    }
    // At the end of the input the number may go on; inside a container the
    // caller then reports a prefix anyway, and at the top level it is whole.
    Step::Next(at)
}

fn scan_literal(input: &[u8], start: usize, word: &[u8]) -> Step {
    let rest = &input[start..];
    if rest.starts_with(word) {
        Step::Next(start + word.len())
    } else if word.starts_with(rest) {
        Step::End
    } else {
        Step::Bad
    }
}

// ---- GraphQL ----------------------------------------------------------------

/// A JSON body that is a GraphQL request (or a batch of them).
fn graphql_in_json(whole: &str, partial: bool) -> Option<Kind> {
    if partial || whole.len() > SNIFF_WINDOW {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(whole).ok()?;
    let first = match &value {
        serde_json::Value::Array(items) => items.first()?,
        other => other,
    };
    let object = first.as_object()?;
    let named = object
        .get("operationName")
        .and_then(serde_json::Value::as_str)
        .and_then(clean_name);
    if let Some(query) = object.get("query").and_then(serde_json::Value::as_str) {
        let (operation_type, from_query) = graphql_operation(query)?;
        return Some(Kind::GraphQl {
            operation_type,
            operation_name: named.or(from_query),
        });
    }
    // A persisted query (Apollo APQ) sends a hash instead of the text.
    let persisted = object
        .get("extensions")
        .and_then(|e| e.get("persistedQuery"))
        .is_some();
    (persisted && named.is_some()).then_some(Kind::GraphQl {
        operation_type: None,
        operation_name: named,
    })
}

/// A body that is a GraphQL document itself (`application/graphql`, or
/// starting with an operation keyword).
fn bare_graphql(trimmed: &str, declared: bool) -> Option<Kind> {
    let starts_with_keyword = ["query", "mutation", "subscription", "fragment"]
        .iter()
        .any(|k| {
            trimmed.strip_prefix(k).is_some_and(|rest| {
                rest.starts_with(|c: char| c.is_ascii_whitespace() || c == '{' || c == '(')
            })
        });
    // Undeclared, prose can start with "query"; a document has a selection.
    if !(declared || (starts_with_keyword && trimmed.contains('{'))) {
        return None;
    }
    let (operation_type, operation_name) = graphql_operation(trimmed)?;
    Some(Kind::GraphQl {
        operation_type,
        operation_name,
    })
}

/// A GraphQL operation name, if it is one: `[_A-Za-z][_0-9A-Za-z]*`, at most
/// 128 bytes.
fn clean_name(name: &str) -> Option<String> {
    let mut chars = name.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c == '_' || c.is_ascii_alphabetic());
    let ok = first_ok
        && name.len() <= MAX_OPERATION_NAME
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric());
    ok.then(|| name.to_owned())
}

/// The first operation of a GraphQL document: its type and name. `None` when
/// the text does not look like GraphQL. Scans tokens at brace depth 0,
/// skipping strings, comments and fragment definitions.
fn graphql_operation(doc: &str) -> Option<(Option<String>, Option<String>)> {
    let bytes = doc.as_bytes();
    let mut at = 0usize;
    let mut depth = 0usize;
    let mut seen_any = false;
    let mut pending_type: Option<&str> = None;
    while at < bytes.len() {
        let byte = bytes[at];
        match byte {
            b'#' => {
                at = bytes[at..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(bytes.len(), |p| at + p);
            }
            b'"' => {
                let block = bytes[at..].starts_with(b"\"\"\"");
                let (open, close): (usize, &[u8]) = if block { (3, b"\"\"\"") } else { (1, b"\"") };
                let body = &bytes[at + open..];
                at = find(body, close).map_or(bytes.len(), |p| at + open + p + close.len());
            }
            b'{' => {
                if depth == 0 {
                    if let Some(kind) = pending_type {
                        return Some((Some(kind.to_owned()), None));
                    }
                    if !seen_any {
                        // Shorthand `{ ... }` is an anonymous query.
                        return Some((Some("query".to_owned()), None));
                    }
                }
                depth += 1;
                at += 1;
            }
            b'}' => {
                depth = depth.checked_sub(1)?;
                at += 1;
            }
            b'(' | b'@' if depth == 0 => {
                if let Some(kind) = pending_type {
                    return Some((Some(kind.to_owned()), None));
                }
                at += 1;
            }
            b'_' | b'a'..=b'z' | b'A'..=b'Z' => {
                let end = bytes[at..]
                    .iter()
                    .position(|&b| !(b == b'_' || b.is_ascii_alphanumeric()))
                    .map_or(bytes.len(), |p| at + p);
                let word = &doc[at..end];
                if depth == 0 {
                    if let Some(kind) = pending_type {
                        return Some((Some(kind.to_owned()), clean_name(word)));
                    }
                    match word {
                        "query" | "mutation" | "subscription" => pending_type = Some(word),
                        "fragment" | "on" => {}
                        _ if !seen_any => return None,
                        _ => {}
                    }
                    seen_any = true;
                }
                at = end;
            }
            b' ' | b'\t' | b'\n' | b'\r' | b',' => at += 1,
            _ if depth == 0 && !seen_any => return None,
            _ => at += 1,
        }
    }
    pending_type.map(|kind| (Some(kind.to_owned()), None))
}

/// Most root fields kept for one request.
const MAX_ROOT_FIELDS: usize = 64;

/// The root fields a GraphQL request body selects, each as `type name`
/// (`query user`, `mutation login`), in order, no repeats.
///
/// The body is a JSON request (the first of a batch) or a bare GraphQL
/// document. With several operations in the document, the one `operationName`
/// names is read; with no name, the first. Aliases give the field's own name.
/// Fragments at the root are followed, inline ones and those spread by name,
/// also from one to the next (bn-1m7hp); a name that is not defined adds
/// nothing. Empty when the body is not a GraphQL request, the operation is not
/// found or a persisted query sends no text. At most 64 are read.
#[must_use]
pub fn graphql_root_fields(body: &[u8]) -> Vec<String> {
    if body.len() > SNIFF_WINDOW {
        return Vec::new();
    }
    let Ok(text) = std::str::from_utf8(body) else {
        return Vec::new();
    };
    let trimmed = text.trim_start();
    if trimmed.starts_with(['{', '[']) {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            return Vec::new();
        };
        let first = match &value {
            serde_json::Value::Array(items) => items.first(),
            other => Some(other),
        };
        let Some(object) = first.and_then(serde_json::Value::as_object) else {
            return Vec::new();
        };
        let Some(query) = object.get("query").and_then(serde_json::Value::as_str) else {
            return Vec::new();
        };
        let named = object
            .get("operationName")
            .and_then(serde_json::Value::as_str)
            .and_then(clean_name);
        // A document that is not GraphQL at all (`graphql_operation` is
        // `None`) selects no field.
        if graphql_operation(query).is_none() {
            return Vec::new();
        }
        return root_fields(query, named.as_deref());
    }
    if graphql_operation(trimmed).is_none() {
        return Vec::new();
    }
    root_fields(trimmed, None)
}

/// What a selection set holds at its own level.
enum Selected<'a> {
    Field(&'a str),
    /// `...Name`.
    Spread(&'a str),
}

/// An operation, or a fragment (no kind), of a GraphQL document.
#[derive(Default)]
struct Definition<'a> {
    /// `query`, `mutation` or `subscription`.
    kind: Option<&'static str>,
    name: Option<&'a str>,
    /// At its root, and in the inline fragments there.
    selected: Vec<Selected<'a>>,
}

/// The root fields of one operation of `doc`: the one called `want`, or the
/// first when `want` is `None`.
///
/// Whoever sends the document may have its fragments name each other in a
/// circle, or each the next one twice. Each is followed once, as it adds
/// nothing the second time, so the work is bounded by the document's length.
fn root_fields(doc: &str, want: Option<&str>) -> Vec<String> {
    let definitions = definitions(doc);
    let mut fragments = std::collections::HashMap::new();
    for definition in definitions.iter().filter(|d| d.kind.is_none()) {
        fragments.entry(definition.name).or_insert(definition);
    }
    let operation = definitions
        .iter()
        .find(|d| d.kind.is_some() && (want.is_none() || d.name == want));
    let Some((kind, operation)) = operation.and_then(|o| Some((o.kind?, o))) else {
        return Vec::new();
    };
    let mut fields: Vec<String> = Vec::new();
    let mut open = vec![operation.selected.iter()];
    while let Some(selected) = open.last_mut() {
        match selected.next() {
            None => {
                open.pop();
            }
            Some(Selected::Field(name)) => {
                let field = format!("{kind} {name}");
                if fields.len() < MAX_ROOT_FIELDS && !fields.contains(&field) {
                    fields.push(field);
                }
            }
            Some(Selected::Spread(name)) => {
                if let Some(fragment) = fragments.remove(&Some(*name)) {
                    open.push(fragment.selected.iter());
                }
            }
        }
    }
    fields
}

/// The operations and fragments of `doc`, in order; none when a brace closes
/// that was not open.
#[allow(
    clippy::too_many_lines,
    reason = "one token scan of a GraphQL document; its state is shared by every arm"
)]
fn definitions(doc: &str) -> Vec<Definition<'_>> {
    /// What `...` before this began.
    #[derive(PartialEq)]
    enum Dots {
        No,
        /// Next: a fragment's name, `on`, or an inline fragment's braces.
        Read,
        /// `on` and a type. Next: the braces.
        On,
    }
    fn end_field<'a>(out: &mut [Definition<'a>], pending: &mut Option<&'a str>) {
        if let (Some(field), Some(last)) = (pending.take(), out.last_mut()) {
            last.selected.push(Selected::Field(field));
        }
    }
    let bytes = doc.as_bytes();
    let mut out: Vec<Definition<'_>> = Vec::new();
    // The words of a definition before its braces.
    let mut head: Option<Definition<'_>> = None;
    let mut at = 0usize;
    // The braces open: of the definition and of inline fragments at its root,
    // then of a field and all in it.
    let mut roots = 0usize;
    let mut nested = 0usize;
    let mut parens = 0usize;
    let mut after_at = false;
    let mut dots = Dots::No;
    let mut pending: Option<&str> = None;
    while at < bytes.len() {
        match bytes[at] {
            b'#' => {
                at = bytes[at..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(bytes.len(), |p| at + p);
            }
            b'"' => {
                let block = bytes[at..].starts_with(b"\"\"\"");
                let (open, close): (usize, &[u8]) = if block { (3, b"\"\"\"") } else { (1, b"\"") };
                let rest = &bytes[at + open..];
                at = find(rest, close).map_or(bytes.len(), |p| at + open + p + close.len());
            }
            b'(' => {
                parens += 1;
                at += 1;
            }
            b')' => {
                parens = parens.saturating_sub(1);
                at += 1;
            }
            _ if parens > 0 => at += 1,
            b'{' => {
                if nested > 0 {
                    nested += 1;
                } else if roots == 0 {
                    // Braces alone are an anonymous query.
                    out.push(head.take().unwrap_or_else(|| Definition {
                        kind: Some("query"),
                        ..Definition::default()
                    }));
                    roots = 1;
                } else if dots == Dots::No {
                    end_field(&mut out, &mut pending);
                    nested = 1;
                } else {
                    dots = Dots::No;
                    roots += 1;
                }
                at += 1;
            }
            b'}' => {
                if nested > 0 {
                    nested -= 1;
                } else if roots > 0 {
                    end_field(&mut out, &mut pending);
                    dots = Dots::No;
                    roots -= 1;
                } else {
                    return Vec::new();
                }
                at += 1;
            }
            b':' => {
                // What came before was an alias.
                pending = None;
                at += 1;
            }
            b'@' => {
                after_at = true;
                at += 1;
            }
            b'.' if bytes[at..].starts_with(b"...") => {
                if nested == 0 && roots > 0 {
                    end_field(&mut out, &mut pending);
                    dots = Dots::Read;
                }
                at += 3;
            }
            b'_' | b'a'..=b'z' | b'A'..=b'Z' => {
                let end = bytes[at..]
                    .iter()
                    .position(|&b| !(b == b'_' || b.is_ascii_alphanumeric()))
                    .map_or(bytes.len(), |p| at + p);
                let word = &doc[at..end];
                at = end;
                if after_at {
                    after_at = false;
                } else if roots == 0 {
                    let kind = ["query", "mutation", "subscription"];
                    let kind = kind.into_iter().find(|kind| *kind == word);
                    match &mut head {
                        None if kind.is_some() || word == "fragment" => {
                            head = Some(Definition {
                                kind,
                                ..Definition::default()
                            });
                        }
                        Some(head) if head.name.is_none() => head.name = Some(word),
                        _ => {}
                    }
                } else if nested == 0 {
                    match dots {
                        Dots::Read if word == "on" => dots = Dots::On,
                        Dots::Read => {
                            if let Some(last) = out.last_mut() {
                                last.selected.push(Selected::Spread(word));
                            }
                            dots = Dots::No;
                        }
                        Dots::On => {}
                        Dots::No => {
                            end_field(&mut out, &mut pending);
                            pending = Some(word).filter(|w| w.len() <= MAX_OPERATION_NAME);
                        }
                    }
                }
            }
            _ => at += 1,
        }
    }
    out
}

// ---- markup -------------------------------------------------------------------

/// The tags WHATWG MIME sniffing takes as HTML, plus a few common ones.
const HTML_TAGS: [&str; 24] = [
    "html", "head", "body", "script", "iframe", "h1", "div", "font", "table", "a", "style",
    "title", "b", "br", "p", "meta", "link", "span", "img", "form", "ul", "section", "main",
    "noscript",
];

fn markup(trimmed: &str) -> Option<Kind> {
    if !trimmed.starts_with('<') {
        return None;
    }
    let head: String = trimmed
        .get(..trimmed.len().min(1024))
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    let head = head.as_str();
    if head.starts_with("<?xml") {
        let after = head.find("?>").map_or("", |p| head[p + 2..].trim_start());
        return Some(if is_html_start(after) {
            Kind::Html
        } else {
            Kind::Xml
        });
    }
    if is_html_start(head) {
        return Some(Kind::Html);
    }
    // Any other element start (`<name`, a `<!DOCTYPE` that is not html).
    let rest = &head[1..];
    let element = rest.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        || rest.starts_with("!doctype");
    element.then_some(Kind::Xml)
}

fn is_html_start(head: &str) -> bool {
    if head.starts_with("<!doctype html") || head.starts_with("<!--") {
        return true;
    }
    let Some(rest) = head.strip_prefix('<') else {
        return false;
    };
    HTML_TAGS.iter().any(|tag| {
        rest.strip_prefix(tag)
            .is_some_and(|after| after.starts_with([' ', '>', '\t', '\n', '\r', '/']))
    })
}

// ---- multipart, JWT, base64, form ---------------------------------------------

fn multipart(text: &str, declared_boundary: Option<&str>) -> Option<Kind> {
    let body = text.trim_start_matches(['\r', '\n']);
    let first_line = body.lines().next()?;
    let candidate = first_line.strip_prefix("--")?.trim_end();
    if let Some(boundary) = declared_boundary {
        return (candidate == boundary).then(|| Kind::Multipart {
            boundary: Some(boundary.to_owned()),
        });
    }
    // RFC 2046 boundary: 1 to 70 characters from a restricted set.
    let valid = (1..=70).contains(&candidate.len())
        && candidate
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"'()+_,-./:=?".contains(&b));
    let head = body
        .get(..body.len().min(2048))
        .unwrap_or(body)
        .to_ascii_lowercase();
    (valid && head.contains("\ncontent-disposition:")).then(|| Kind::Multipart {
        boundary: Some(candidate.to_owned()),
    })
}

/// A token, by the one recognizer (`codec_text::jwt`, "One recognizer";
/// bn-1u5ys): what the shared reader accepts or refuses, no `eyJ` prefix
/// assumed.
fn is_jwt(whole: &str) -> bool {
    whole.len() <= MAX_TOKEN
        && jwt::looks_like(whole)
        && matches!(
            jwt::parse(whole, jwt::MAX_SEGMENT),
            Ok(_) | Err(CodecError::Refused(_))
        )
}

/// The whole body is base64 (either alphabet, padded or not) of a JSON object
/// or array.
fn is_base64_json(whole: &str) -> bool {
    if whole.len() < 8 || whole.len() > MAX_TOKEN {
        return false;
    }
    let std_alphabet = whole
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b));
    let url_alphabet = whole
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_=".contains(&b));
    let decoded = if std_alphabet {
        STANDARD_PAD_INDIFFERENT.decode(whole)
    } else if url_alphabet {
        URL_SAFE_PAD_INDIFFERENT.decode(whole)
    } else {
        return false;
    };
    let Ok(decoded) = decoded else {
        return false;
    };
    let inner = decoded.trim_ascii();
    (inner.starts_with(b"{") || inner.starts_with(b"[")) && scan_json(inner) == JsonScan::Complete
}

/// `application/x-www-form-urlencoded`: `key=value` pairs joined by `&`,
/// only characters a form encoder emits, and valid `%XX` escapes.
///
/// Strict (`loose` false) also needs a pair with a value or two pairs, so a
/// lone `word=` (often base64 padding) is not called a form; loose accepts
/// any such text, for a body declared as a form.
fn is_form(whole: &str, loose: bool) -> bool {
    if whole.is_empty() || whole.len() > SNIFF_WINDOW {
        return false;
    }
    let bytes = whole.as_bytes();
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"%+-._~*=&;[]!$'(),:@/?|".contains(&b);
    if !bytes.iter().all(|&b| allowed(b)) {
        return false;
    }
    let mut at = 0;
    while let Some(p) = bytes[at..].iter().position(|&b| b == b'%') {
        let escape = at + p;
        let hex = bytes.get(escape + 1..escape + 3);
        if !hex.is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)) {
            return false;
        }
        at = escape + 3;
    }
    if loose {
        return true;
    }
    let mut pairs = 0usize;
    let mut valued = false;
    for pair in whole.split('&').filter(|p| !p.is_empty()) {
        let Some((key, value)) = pair.split_once('=') else {
            return false;
        };
        if key.is_empty() {
            return false;
        }
        pairs += 1;
        valued |= !value.is_empty();
    }
    pairs >= 2 || valued
}
