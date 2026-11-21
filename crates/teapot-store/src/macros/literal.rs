//! Literal credential values in a macro: found on load (refused) and
//! replaced by references on write.
//!
//! What counts as sensitive is what the export redaction counts
//! ([`Redactor`], plan 13): cookies, `Authorization` and
//! `Proxy-Authorization`, header, query, form, multipart, JSON and XML
//! fields with a sensitive name (built in, plus the names the caller adds
//! with [`Redactor::with_names`]), and the secret formats (JWTs, cloud and
//! service keys, PEM keys, `Bearer`/`Basic` credentials, passwords in URLs).
//!
//! The check replaces every reference by the mask (`[REDACTED]`) and asks
//! the redactor whether anything else would be masked. What would be is a
//! literal value, and the [`Site`] names the step and field. The value is
//! never put in a message.
//!
//! Owner: bn-3k9g.

use std::fmt;

use teapot_core::flow::Headers;
use teapot_core::macros::{
    Body, HeaderLine, Macro, Piece, Reference, Site, Step, Sub, Template, decode_base64,
};

use crate::export::redact::{MASK, Redactor};

/// The mask as text.
const MASK_STR: &str = "[REDACTED]";

/// Shortest session secret value that [`sanitize`] looks for: shorter ones
/// would match ordinary text.
pub const MIN_SECRET_LEN: usize = 4;

/// A credential value known to the project (`session_secrets`), for
/// [`sanitize`]. Its `Debug` never shows the value.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue {
    /// The session.
    pub session: String,
    /// The secret's name.
    pub name: String,
    /// The value.
    pub value: Vec<u8>,
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretValue")
            .field("session", &self.session)
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

/// `"[REDACTED]"` (the JSON mask) read as `[REDACTED]`, so a reference in
/// an unquoted JSON position is not taken for a literal.
fn normalise(bytes: &[u8]) -> Vec<u8> {
    let quoted = b"\"[REDACTED]\"";
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(quoted) {
            out.extend_from_slice(MASK);
            i += quoted.len();
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn differs(before: &[u8], after: &[u8]) -> bool {
    normalise(before) != normalise(after)
}

const fn site(step: usize, field: String) -> Site {
    Site {
        step: Some(step + 1),
        field,
    }
}

fn clip(s: &str) -> String {
    let c: String = s.chars().take(64).collect();
    c.escape_debug().to_string()
}

const fn is(name: &str, wanted: &str) -> bool {
    name.eq_ignore_ascii_case(wanted)
}

const fn is_authorization(name: &str) -> bool {
    is(name, "authorization") || is(name, "proxy-authorization")
}

/// True when `text` is only masks and whitespace.
fn only_masks(text: &str) -> bool {
    text.replace(MASK_STR, "").trim().is_empty()
}

/// An `Authorization` value is literal when, past an optional scheme word,
/// anything but references is left.
fn authorization_is_literal(masked: &str) -> bool {
    let v = masked.trim();
    if only_masks(v) {
        return false;
    }
    match v.split_once(char::is_whitespace) {
        Some((scheme, rest)) => !scheme.contains(MASK_STR) && !only_masks(rest),
        // One word that is not a mask: a credential with no scheme.
        None => true,
    }
}

/// The first cookie in a `Cookie` value whose value is not a reference.
fn literal_cookie(masked: &str) -> Option<String> {
    for pair in masked.split(';') {
        let pair = pair.trim();
        if pair.is_empty() || only_masks(pair) {
            continue;
        }
        match pair.split_once('=') {
            Some((name, value)) => {
                if !only_masks(value) {
                    return Some(name.trim().to_owned());
                }
            }
            None => return Some(String::new()),
        }
    }
    None
}

/// The content type of a step's request, for reading its body.
fn content_headers(step: &Step) -> Headers {
    let mut h = Headers::default();
    for HeaderLine(name, value) in &step.request.headers {
        if is(name, "content-type") {
            h.push(name.as_bytes(), value.masked(MASK_STR).into_bytes());
        }
    }
    h
}

/// The name of the field a body difference falls in: the nearest
/// `name=` or `"name":` before `offset`.
fn field_near(text: &[u8], offset: usize) -> Option<String> {
    let head = text.get(..offset.min(text.len()))?;
    let end = head
        .iter()
        .rposition(|&b| matches!(b, b'=' | b':' | b'>'))?;
    let before = &head[..end];
    let before = before.strip_suffix(b"\"").unwrap_or(before);
    let start = before
        .iter()
        .rposition(|&b| matches!(b, b'&' | b'"' | b'{' | b',' | b'<' | b'\n' | b' ' | b'?'))
        .map_or(0, |p| p + 1);
    let name = String::from_utf8_lossy(&before[start..]).trim().to_owned();
    (!name.is_empty()).then(|| clip(&name))
}

fn first_difference(a: &[u8], b: &[u8]) -> usize {
    a.iter()
        .zip(b)
        .position(|(x, y)| x != y)
        .unwrap_or_else(|| a.len().min(b.len()))
}

/// The first place in `mac` that holds a literal sensitive value, if any.
#[must_use]
pub fn find_literal(mac: &Macro, rules: &Redactor) -> Option<Site> {
    mac.steps
        .iter()
        .enumerate()
        .find_map(|(i, step)| literal_in_step(i, step, rules))
}

fn literal_in_step(i: usize, step: &Step, rules: &Redactor) -> Option<Site> {
    let req = &step.request;
    // URL: query and fragment fields by name, user information, formats.
    let url = req.url.masked(MASK_STR);
    if differs(url.as_bytes(), &rules.url(url.as_bytes())) {
        let query = url.split_once('?').map_or("", |(_, q)| q);
        let named = query.split(['&', '#']).find_map(|pair| {
            let probe = format!("/?{pair}");
            differs(probe.as_bytes(), &rules.url(probe.as_bytes()))
                .then(|| pair.split_once('=').map_or(pair, |(n, _)| n).to_owned())
        });
        return Some(site(
            i,
            named.map_or_else(|| "url".to_owned(), |n| format!("url query {}", clip(&n))),
        ));
    }
    // Headers.
    for HeaderLine(name, value) in &req.headers {
        let masked = value.masked(MASK_STR);
        let literal = if is(name, "cookie") {
            if let Some(cookie) = literal_cookie(&masked) {
                return Some(site(
                    i,
                    format!("header {} cookie {}", clip(name), clip(&cookie)),
                ));
            }
            false
        } else if is_authorization(name) {
            authorization_is_literal(&masked)
        } else {
            rules
                .header_value(name.as_bytes(), masked.as_bytes())
                .is_some_and(|new| differs(masked.as_bytes(), &new))
        };
        if literal {
            return Some(Site::header(i, name));
        }
    }
    // Body.
    let headers = content_headers(step);
    let body = match &req.body {
        Some(Body::Text(t)) => Some(t.masked(MASK_STR).into_bytes()),
        Some(Body::Base64(b)) => decode_base64(b).ok(),
        None => None,
    };
    if let Some(body) = body {
        let redacted = rules.body_bytes(&headers, &body);
        if differs(&body, &redacted) {
            let at = first_difference(&normalise(&body), &normalise(&redacted));
            let field = field_near(&normalise(&body), at)
                .map_or_else(|| "body".to_owned(), |n| format!("body field {n}"));
            return Some(site(i, field));
        }
    }
    // Substitutions: a sensitive location with a literal value, or a format.
    for sub in &step.substitute {
        if sub_is_literal(sub, rules) {
            return Some(site(i, format!("substitute {}", clip(sub.at.as_str()))));
        }
    }
    // Extract expressions hold no values, but a pasted token is one.
    for e in &step.extract {
        if rules.scrub(e.expr.as_bytes()) != e.expr.as_bytes() {
            return Some(site(i, format!("extract {}", clip(&e.name))));
        }
    }
    None
}

fn sub_is_literal(sub: &Sub, rules: &Redactor) -> bool {
    use teapot_core::edit::Location;
    let masked = sub.value.masked(MASK_STR);
    if rules.scrub(masked.as_bytes()) != masked.as_bytes() {
        return true;
    }
    let path = sub.at.path();
    let last = path
        .rsplit(['.', '[', ']'])
        .find(|s| !s.is_empty())
        .unwrap_or(path)
        .trim_matches('"');
    let sensitive = match sub.at.location() {
        Location::Cookie => true,
        Location::Header if is_authorization(path) => {
            return authorization_is_literal(&masked);
        }
        _ => rules.is_sensitive_name(last.as_bytes()),
    };
    sensitive && !only_masks(&masked)
}

/// `mac` with every value that has an obvious reference replaced by it:
///
/// - each occurrence of a session secret's value (at least
///   [`MIN_SECRET_LEN`] bytes, UTF-8) in a URL, header value, text body or
///   substitution becomes `{{secret:<session>.<name>}}`;
/// - each cookie value in a `Cookie` header becomes
///   `{{session.cookie.<name>}}`;
/// - an `Authorization` or `Proxy-Authorization` value, or the value of a
///   header with a sensitive name, that is not already references becomes
///   `{{session.header.<Name>}}`.
///
/// What has no obvious reference (a sensitive form or JSON field that
/// matches no secret, a base64 body) is left; [`find_literal`] then refuses
/// it, and the fix is to store the value as a session secret first.
#[must_use]
pub fn sanitize(mac: &Macro, rules: &Redactor, secrets: &[SecretValue]) -> Macro {
    let mut secrets: Vec<(&SecretValue, &str)> = secrets
        .iter()
        .filter(|s| s.value.len() >= MIN_SECRET_LEN)
        .filter_map(|s| Some((s, std::str::from_utf8(&s.value).ok()?)))
        .collect();
    // Longest first, so a secret inside another is not matched first.
    secrets.sort_by_key(|(_, v)| std::cmp::Reverse(v.len()));
    let mut out = mac.clone();
    for step in &mut out.steps {
        let req = &mut step.request;
        req.url = replace_secrets(&req.url, &secrets);
        for HeaderLine(name, value) in &mut req.headers {
            let mut v = replace_secrets(value, &secrets);
            if is(name, "cookie") {
                v = cookie_references(&v);
            } else if is_authorization(name) {
                if authorization_is_literal(&v.masked(MASK_STR)) {
                    v = session_header(name);
                }
            } else if rules.is_sensitive_name(name.as_bytes())
                && !is(name, "set-cookie")
                && !only_masks(&v.masked(MASK_STR))
            {
                v = session_header(name);
            }
            *value = v;
        }
        if let Some(Body::Text(t)) = &mut req.body {
            *t = replace_secrets(t, &secrets);
        }
        for sub in &mut step.substitute {
            sub.value = replace_secrets(&sub.value, &secrets);
        }
    }
    out
}

fn session_header(name: &str) -> Template {
    Template::from_pieces(vec![Piece::Ref(Reference::SessionHeader(name.to_owned()))])
}

/// Replaces each secret value found in the literal parts of `t`.
fn replace_secrets(t: &Template, secrets: &[(&SecretValue, &str)]) -> Template {
    if secrets.is_empty() {
        return t.clone();
    }
    let mut pieces = t.pieces().to_vec();
    for (secret, value) in secrets {
        let reference = Reference::Secret {
            session: secret.session.clone(),
            name: secret.name.clone(),
        };
        let mut next = Vec::with_capacity(pieces.len());
        for piece in pieces {
            match piece {
                Piece::Literal(text) if text.contains(value) => {
                    let mut parts = text.split(value).peekable();
                    while let Some(part) = parts.next() {
                        next.push(Piece::Literal(part.to_owned()));
                        if parts.peek().is_some() {
                            next.push(Piece::Ref(reference.clone()));
                        }
                    }
                }
                other => next.push(other),
            }
        }
        pieces = next;
    }
    Template::from_pieces(pieces)
}

/// A `Cookie` value with every literal cookie value replaced by
/// `{{session.cookie.<name>}}` (cookies whose name is not a token are left
/// for the check to refuse).
fn cookie_references(t: &Template) -> Template {
    // Split the pieces into `;`-separated segments (only literal text holds
    // separators).
    let mut segments: Vec<Vec<Piece>> = vec![Vec::new()];
    for piece in t.pieces() {
        match piece {
            Piece::Literal(text) => {
                let mut parts = text.split(';').peekable();
                while let Some(part) = parts.next() {
                    if let Some(last) = segments.last_mut() {
                        last.push(Piece::Literal(part.to_owned()));
                    }
                    if parts.peek().is_some() {
                        segments.push(Vec::new());
                    }
                }
            }
            r @ Piece::Ref(_) => {
                if let Some(last) = segments.last_mut() {
                    last.push(r.clone());
                }
            }
        }
    }
    let mut out: Vec<Piece> = Vec::new();
    for (n, segment) in segments.into_iter().enumerate() {
        if n > 0 {
            out.push(Piece::Literal(";".to_owned()));
        }
        out.extend(cookie_segment(segment));
    }
    Template::from_pieces(out)
}

fn cookie_segment(segment: Vec<Piece>) -> Vec<Piece> {
    // `name=value`: the name and `=` are in the first literal piece.
    let Some(Piece::Literal(first)) = segment.first() else {
        return segment;
    };
    let Some((name_part, value_head)) = first.split_once('=') else {
        return segment;
    };
    let name = name_part.trim();
    let value_literal = segment[1..]
        .iter()
        .fold(value_head.trim().to_owned(), |mut acc, p| {
            if let Piece::Literal(s) = p {
                acc.push_str(s.trim());
            }
            acc
        });
    let valid = !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    if value_literal.is_empty() || !valid {
        return segment;
    }
    let lead = &name_part[..name_part.len() - name_part.trim_start().len()];
    vec![
        Piece::Literal(format!("{lead}{name}=")),
        Piece::Ref(Reference::SessionCookie(name.to_owned())),
    ]
}

/// True when any secret value (at least [`MIN_SECRET_LEN`] bytes) is in
/// `text`: the last check before a macro file is written.
#[must_use]
pub fn contains_secret(text: &[u8], secrets: &[SecretValue]) -> bool {
    secrets.iter().any(|s| {
        s.value.len() >= MIN_SECRET_LEN && text.windows(s.value.len()).any(|w| w == s.value)
    })
}
