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
    Body, HeaderLine, Macro, Piece, Reference, Site, Step, Sub, SubAt, Template, decode_base64,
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
    // bn-13yf round 11: whole, or withheld when a cut could hide a value.
    teapot_core::redact::cut_for_message(s, 64)
        .escape_debug()
        .to_string()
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

/// Whether [`Redactor::body_bytes`] reads `body` as JSON: no form,
/// multipart or XML content type, and a JSON one or an object or array
/// first.
fn json_routed(headers: &Headers, body: &[u8]) -> bool {
    let kind = headers.get(b"content-type").map_or_else(String::new, |v| {
        String::from_utf8_lossy(v).to_ascii_lowercase()
    });
    if ["x-www-form-urlencoded", "multipart/form-data", "xml"]
        .iter()
        .any(|k| kind.contains(k))
    {
        return false;
    }
    let first = body.iter().find(|b| !b.is_ascii_whitespace());
    kind.contains("json") || matches!(first, Some(b'{' | b'['))
}

/// `body` with each mask outside a JSON string written as the JSON string
/// mask (bn-oex6, th-3696t2). A reference in an unquoted JSON position
/// (`"n": {{count}}`) is masked bare, and a bare mask is no JSON value:
/// the JSON walker masks the rest of the body from it. Quoted, the body is
/// read as the template means it, and [`normalise`] reads both as one.
fn quote_bare_masks(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut in_string = false;
    let mut i = 0;
    while let Some(&b) = body.get(i) {
        if in_string {
            out.push(b);
            if b == b'\\' {
                if let Some(&next) = body.get(i + 1) {
                    out.push(next);
                    i += 1;
                }
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
        } else if body.get(i..).is_some_and(|rest| rest.starts_with(MASK)) {
            out.extend_from_slice(b"\"[REDACTED]\"");
            i += MASK.len();
        } else {
            in_string = b == b'"';
            out.push(b);
            i += 1;
        }
    }
    out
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
        } else if only_masks(&masked) {
            // References only (`{{secret:a.p}}{{secret:b.t}}`): no literal.
            // bn-oex6: redaction no longer leaves a value of masks as it
            // stands; it masks it to one mask.
            false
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
        let body = if json_routed(&headers, &body) {
            quote_bare_masks(&body)
        } else {
            body
        };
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
        let body = body_type(step);
        let req = &mut step.request;
        req.url = replace_secrets(&req.url, Kind::Url, body, &secrets);
        for HeaderLine(name, value) in &mut req.headers {
            let mut v = replace_secrets(value, Kind::Plain, body, &secrets);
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
            *t = replace_secrets(t, Kind::Body, body, &secrets);
        }
        for sub in &mut step.substitute {
            sub.value = replace_secrets(&sub.value, Kind::Plain, body, &secrets);
        }
    }
    out
}

fn session_header(name: &str) -> Template {
    Template::from_pieces(vec![Piece::Ref(Reference::SessionHeader(name.to_owned()))])
}

/// Replaces each secret value found in the literal parts of `t`.
///
/// The one place each value may stand (a field name set by reference,
/// [`mask_exempt`]) is left as it is; every other copy is replaced.
fn replace_secrets(
    t: &Template,
    kind: Kind,
    body: BodyType,
    secrets: &[(&SecretValue, &str)],
) -> Template {
    if secrets.is_empty() {
        return t.clone();
    }
    let mut t = t.clone();
    for (secret, value) in secrets {
        let ok = |r: &Reference| {
            matches!(r, Reference::Secret { session, name }
                if secrets.iter().any(|(o, v)| v == value && &o.session == session && &o.name == name))
        };
        let masked = mask_template(&t, kind, body, value, &ok);
        let pieces = masked.pieces().to_vec();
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
        t = unmask_template(&Template::from_pieces(next), value);
    }
    t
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

/// As [`contains_secret`] on the file text of `mac` (bn-39fr).
///
/// The one place each secret may stand is set aside ([`mask_exempt`]).
/// Nothing else is exempt: the text is the macro as a whole, not a search
/// for names.
#[must_use]
pub fn macro_text_holds(mac: &Macro, text: &str, secrets: &[SecretValue]) -> bool {
    secrets.iter().any(|s| {
        if s.value.len() < MIN_SECRET_LEN {
            return false;
        }
        let view = text_view(mac, &s.value, secrets);
        let own = super::to_file_text(&view);
        // Not writable as text: nothing is exempt.
        let text = own.as_deref().unwrap_or(text);
        text.as_bytes().windows(s.value.len()).any(|w| w == s.value)
    })
}

/// `mac` as the text checks read it (bn-39fr): [`mask_exempt`], and each
/// reference written as `{{r}}`, since a reference's name (`s.password`)
/// is not a value the macro sends.
#[must_use]
pub fn text_view(mac: &Macro, value: &[u8], secrets: &[SecretValue]) -> Macro {
    let mut out = mask_exempt(mac, value, secrets);
    let plain = |t: &Template| {
        Template::from_pieces(
            t.pieces()
                .iter()
                .map(|p| match p {
                    Piece::Ref(_) => Piece::Ref(Reference::Var("r".to_owned())),
                    lit @ Piece::Literal(_) => lit.clone(),
                })
                .collect(),
        )
    };
    for step in &mut out.steps {
        let req = &mut step.request;
        req.url = plain(&req.url);
        for HeaderLine(_, value) in &mut req.headers {
            *value = plain(value);
        }
        if let Some(Body::Text(t)) = &mut req.body {
            *t = plain(t);
        }
        for sub in &mut step.substitute {
            sub.value = plain(&sub.value);
        }
    }
    out
}

// ---- the one place a credential may stand ----------------------------------------

/// What stands for an exempt name in a masked template: a byte no macro
/// holds as text. A macro that already holds it is not masked.
const EXEMPT_MARK: char = '\u{1}';

/// One character, or one reference, of a template.
#[derive(Clone, PartialEq, Eq)]
enum Item {
    Ch(char),
    Ref(Reference),
}

fn flatten(t: &Template) -> Vec<Item> {
    let mut out = Vec::new();
    for piece in t.pieces() {
        match piece {
            Piece::Literal(s) => out.extend(s.chars().map(Item::Ch)),
            Piece::Ref(r) => out.push(Item::Ref(r.clone())),
        }
    }
    out
}

fn rebuild(items: &[Item]) -> Template {
    let mut pieces = Vec::new();
    let mut text = String::new();
    for item in items {
        match item {
            Item::Ch(c) => text.push(*c),
            Item::Ref(r) => {
                if !text.is_empty() {
                    pieces.push(Piece::Literal(std::mem::take(&mut text)));
                }
                pieces.push(Piece::Ref(r.clone()));
            }
        }
    }
    if !text.is_empty() {
        pieces.push(Piece::Literal(text));
    }
    Template::from_pieces(pieces)
}

/// Which parser reads a template.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A URL: its query is a form.
    Url,
    /// A body: JSON when it starts with `{`, else a form.
    Body,
    /// Anything else: no field names.
    Plain,
}

/// True when `pair` is exactly `<name>=<one reference>` and `ok` takes the
/// reference (a secret whose value is the credential: bn-39fr).
fn is_exempt_pair(pair: &[Item], name: &[char], ok: &dyn Fn(&Reference) -> bool) -> bool {
    let n = name.len();
    pair.len() == n + 2
        && pair[..n].iter().zip(name).all(|(i, c)| *i == Item::Ch(*c))
        && pair[n] == Item::Ch('=')
        && matches!(&pair[n + 1], Item::Ref(r) if ok(r))
}

/// Masks the exempt names of a form (`a=1&name={{secret}}`) in `items`. A
/// form with a pair that has no `=` is malformed: nothing is exempt.
fn mask_form(items: &[Item], name: &[char], ok: &dyn Fn(&Reference) -> bool) -> Vec<Item> {
    let pairs: Vec<&[Item]> = items.split(|i| *i == Item::Ch('&')).collect();
    if pairs
        .iter()
        .any(|p| !p.is_empty() && !p.contains(&Item::Ch('=')))
    {
        return items.to_vec();
    }
    let mut out = Vec::with_capacity(items.len());
    for (n, pair) in pairs.iter().enumerate() {
        if n > 0 {
            out.push(Item::Ch('&'));
        }
        if is_exempt_pair(pair, name, ok) {
            out.push(Item::Ch(EXEMPT_MARK));
            out.extend_from_slice(&pair[name.len()..]);
        } else {
            out.extend_from_slice(pair);
        }
    }
    out
}

/// Masks the exempt names of a JSON object body: a member whose key is
/// exactly `name` and whose value is exactly one secret reference as a
/// string. A body that is not a JSON object (references read as strings)
/// masks nothing.
fn mask_json(items: &[Item], name: &[char], ok: &dyn Fn(&Reference) -> bool) -> Vec<Item> {
    // A private-use character: valid inside a JSON string.
    const REF: char = '\u{E000}';
    if items.contains(&Item::Ch(REF)) || items.contains(&Item::Ch(EXEMPT_MARK)) {
        return items.to_vec();
    }
    let chars: Vec<char> = items
        .iter()
        .map(|i| match i {
            Item::Ch(c) => *c,
            Item::Ref(_) => REF,
        })
        .collect();
    let text: String = chars.iter().collect();
    if !matches!(
        serde_json::from_str::<serde_json::Value>(&text),
        Ok(serde_json::Value::Object(_))
    ) {
        return items.to_vec();
    }
    // The strings, as (open quote, close quote) positions.
    let mut strings: Vec<(usize, usize)> = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        if chars[at] == '"' {
            let mut end = at + 1;
            while end < chars.len() && chars[end] != '"' {
                end += if chars[end] == '\\' { 2 } else { 1 };
            }
            strings.push((at, end));
            at = end;
        }
        at += 1;
    }
    let skip = |mut i: usize| {
        while i < chars.len() && chars[i].is_ascii_whitespace() {
            i += 1;
        }
        i
    };
    let mut out = items.to_vec();
    let mut masked: Vec<(usize, usize)> = Vec::new();
    for (n, &(open, close)) in strings.iter().enumerate() {
        let colon = skip(close + 1);
        if chars.get(colon) != Some(&':') {
            continue;
        }
        let value = skip(colon + 1);
        let Some(&(vo, vc)) = strings.get(n + 1) else {
            continue;
        };
        if vo != value || vc != vo + 2 || !matches!(&items[vo + 1], Item::Ref(r) if ok(r)) {
            continue;
        }
        if chars[open + 1..close] == *name {
            masked.push((open + 1, close));
        }
    }
    // Back to front, so earlier positions stay.
    for (from, to) in masked.into_iter().rev() {
        out.splice(from..to, [Item::Ch(EXEMPT_MARK)]);
    }
    out
}

/// How a step's body is read for a field name: by its effective
/// `Content-Type` (bn-39fr), never by how it looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyType {
    /// `application/x-www-form-urlencoded`: names of form pairs.
    Form,
    /// `application/json` or `+json`: names of JSON object members.
    Json,
    /// Anything else, including no `Content-Type`, a repeated one and one
    /// that is not a plain literal: no body name is exempt.
    Other,
}

/// The [`BodyType`] of `step`: exactly one `Content-Type` header (name
/// compared without case) whose value is literal text; its media type,
/// parameters dropped and case ignored, decides.
fn body_type(step: &Step) -> BodyType {
    let mut found = step
        .request
        .headers
        .iter()
        .filter(|HeaderLine(name, _)| is(name, "content-type"));
    let (Some(HeaderLine(_, value)), None) = (found.next(), found.next()) else {
        return BodyType::Other;
    };
    if value.has_references() {
        return BodyType::Other;
    }
    media_body_type(&value.masked(MASK_STR))
}

/// True for an RFC 9110 `tchar`.
const fn tchar(b: u8) -> bool {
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
}

/// The length of the token that starts `s`.
fn token_len(s: &[u8]) -> usize {
    s.iter().take_while(|b| tchar(**b)).count()
}

/// The length of the quoted-string that starts `s` (RFC 9110 5.6.4), or
/// `None` when it is not one.
fn quoted_len(s: &[u8]) -> Option<usize> {
    if s.first() != Some(&b'"') {
        return None;
    }
    let mut i = 1;
    while let Some(&b) = s.get(i) {
        match b {
            b'"' => return Some(i + 1),
            b'\\' => {
                let next = *s.get(i + 1)?;
                if (next < b' ' && next != b'\t') || next == 0x7f {
                    return None;
                }
                i += 2;
            }
            b'\t' | b' ' | 0x21 | 0x23..=0x5b | 0x5d..=0x7e | 0x80..=0xff => i += 1,
            _ => return None,
        }
    }
    None
}

/// Leading spaces and tabs (OWS) of `s`.
fn ows(s: &[u8]) -> usize {
    s.iter().take_while(|c| matches!(c, b' ' | b'\t')).count()
}

/// The [`BodyType`] of one `Content-Type` value, by the media-type grammar
/// of RFC 9110 8.3.1: `type "/" subtype *( OWS ";" OWS parameter )`, each
/// of type and subtype a non-empty token, a parameter `token "="
/// ( token / quoted-string )`. Anything that is not exactly that (a comma,
/// a second slash, an empty token, a parameter with no `=`, a trailing
/// `;`) is [`BodyType::Other`]. Compared without case.
fn media_body_type(text: &str) -> BodyType {
    let text = text.trim_matches([' ', '\t']);
    let b = text.as_bytes();
    let ty = token_len(b);
    if ty == 0 || b.get(ty) != Some(&b'/') {
        return BodyType::Other;
    }
    let sub = token_len(&b[ty + 1..]);
    if sub == 0 {
        return BodyType::Other;
    }
    let essence_end = ty + 1 + sub;
    let mut rest = &b[essence_end..];
    while !rest.is_empty() {
        let Some(after) = rest[ows(rest)..].strip_prefix(b";") else {
            return BodyType::Other;
        };
        let after = &after[ows(after)..];
        let name = token_len(after);
        if name == 0 || after.get(name) != Some(&b'=') {
            return BodyType::Other;
        }
        let value = &after[name + 1..];
        let len = quoted_len(value).unwrap_or_else(|| token_len(value));
        if len == 0 {
            return BodyType::Other;
        }
        rest = &value[len..];
    }
    let essence = text[..essence_end].to_ascii_lowercase();
    if essence == "application/x-www-form-urlencoded" {
        BodyType::Form
    } else if essence == "application/json"
        || essence
            .split_once('/')
            .and_then(|(_, sub)| sub.strip_suffix("+json"))
            .is_some_and(|prefix| !prefix.is_empty())
    {
        BodyType::Json
    } else {
        BodyType::Other
    }
}

/// `t` with each exempt occurrence of `name` replaced by [`EXEMPT_MARK`].
fn mask_template(
    t: &Template,
    kind: Kind,
    body: BodyType,
    name: &str,
    ok: &dyn Fn(&Reference) -> bool,
) -> Template {
    let name: Vec<char> = name.chars().collect();
    if name.is_empty() || kind == Kind::Plain || !t.has_references() {
        return t.clone();
    }
    let items = flatten(t);
    if items.contains(&Item::Ch(EXEMPT_MARK)) {
        return t.clone();
    }
    let masked = match kind {
        Kind::Plain => return t.clone(),
        Kind::Url => {
            let Some(q) = items.iter().position(|i| *i == Item::Ch('?')) else {
                return t.clone();
            };
            let end = items[q..]
                .iter()
                .position(|i| *i == Item::Ch('#'))
                .map_or(items.len(), |p| q + p);
            let mut out = items[..=q].to_vec();
            out.extend(mask_form(&items[q + 1..end], &name, ok));
            out.extend_from_slice(&items[end..]);
            out
        }
        Kind::Body => {
            let first = items
                .iter()
                .find(|i| !matches!(i, Item::Ch(c) if c.is_ascii_whitespace()));
            let braced = first == Some(&Item::Ch('{'));
            match body {
                BodyType::Json if braced => mask_json(&items, &name, ok),
                BodyType::Form if !braced => mask_form(&items, &name, ok),
                _ => return t.clone(),
            }
        }
    };
    rebuild(&masked)
}

/// `t` with [`EXEMPT_MARK`] written back as `name`.
fn unmask_template(t: &Template, name: &str) -> Template {
    let pieces = t
        .pieces()
        .iter()
        .map(|p| match p {
            Piece::Literal(s) => Piece::Literal(s.replace(EXEMPT_MARK, name)),
            r @ Piece::Ref(_) => r.clone(),
        })
        .collect();
    Template::from_pieces(pieces)
}

/// `mac` with the one place `value` may stand set aside (bn-39fr).
///
/// A credential is exempt only as the NAME of a pair of a URL query or a
/// form body, or of a member of a JSON object body (a body is read as the
/// one `Content-Type` of the step says: a form for
/// `application/x-www-form-urlencoded`, JSON for `application/json` or
/// `+json`, nothing for a missing, repeated or other type), whose value is exactly
/// one `{{secret:...}}` reference, and as the matching `at` of a
/// substitution whose value is one such reference (`query:name`,
/// `form:name`, `json:name`). Those spans are replaced by a mark. Every
/// other occurrence stays and is a leak: a path segment, a value (also
/// `note=password=`), a header name or value, a key with a literal value,
/// the method, text the parsers do not read. A form with a pair that has
/// no `=`, and a body that starts with `{` and is not a JSON object, mask
/// nothing. A non-UTF-8 `value` masks nothing.
#[must_use]
pub fn mask_exempt(mac: &Macro, value: &[u8], secrets: &[SecretValue]) -> Macro {
    let Ok(name) = std::str::from_utf8(value) else {
        return mac.clone();
    };
    let ok = |r: &Reference| names_secret(secrets, value, r);
    let mut out = mac.clone();
    for step in &mut out.steps {
        let body = body_type(step);
        let req = &mut step.request;
        req.url = mask_template(&req.url, Kind::Url, body, name, &ok);
        if let Some(Body::Text(t)) = &mut req.body {
            *t = mask_template(t, Kind::Body, body, name, &ok);
        }
        for sub in &mut step.substitute {
            let one_secret = matches!(sub.value.pieces(), [Piece::Ref(r)] if ok(r));
            if !one_secret {
                continue;
            }
            for kind in ["query", "form", "json"] {
                let allowed = match kind {
                    "form" => body == BodyType::Form,
                    "json" => body == BodyType::Json,
                    _ => true,
                };
                if allowed
                    && sub.at.as_str() == format!("{kind}:{name}")
                    && let Ok(at) = SubAt::parse(&format!("{kind}:_"))
                {
                    sub.at = at;
                }
            }
        }
    }
    out
}

/// True when `r` is a secret reference to a secret of `secrets` whose value
/// is `value`: the only reference that makes a name exempt. A variable, a
/// session cookie or header, or a secret that holds another value is not.
fn names_secret(secrets: &[SecretValue], value: &[u8], r: &Reference) -> bool {
    matches!(r, Reference::Secret { session, name }
        if secrets.iter().any(|s| s.value == value && &s.session == session && &s.name == name))
}

/// What stands for a reference in [`literal_forms`]: a byte no token holds
/// and no value spans.
const REFERENCE_MARK: &str = "\0";

/// Most rounds of percent-decoding [`literal_forms`] applies.
const DECODE_ROUNDS: usize = 3;

/// Every literal byte `mac` would store and send, in each form a check
/// reads (bn-oy72).
///
/// The texts are the method, each URL, header name and value, text body
/// (a base64 body as stored and decoded), substitution value and extract
/// expression, every reference written as a NUL; then each of those
/// percent-decoded again and again until it no longer changes (at most
/// [`DECODE_ROUNDS`] rounds), once with `+` kept and once with `+` as a
/// space.
#[must_use]
pub fn literal_forms(mac: &Macro) -> Vec<Vec<u8>> {
    let mut texts: Vec<Vec<u8>> = Vec::new();
    for step in &mac.steps {
        let r = &step.request;
        texts.push(r.method.as_bytes().to_vec());
        texts.push(r.url.masked(REFERENCE_MARK).into_bytes());
        for HeaderLine(name, value) in &r.headers {
            texts.push(name.as_bytes().to_vec());
            texts.push(value.masked(REFERENCE_MARK).into_bytes());
        }
        match &r.body {
            Some(Body::Text(t)) => texts.push(t.masked(REFERENCE_MARK).into_bytes()),
            Some(Body::Base64(b)) => {
                texts.push(b.as_bytes().to_vec());
                if let Ok(bytes) = decode_base64(b) {
                    texts.push(bytes);
                }
            }
            None => {}
        }
        for sub in &step.substitute {
            texts.push(sub.value.masked(REFERENCE_MARK).into_bytes());
        }
        for extract in &step.extract {
            texts.push(extract.expr.as_bytes().to_vec());
        }
    }
    texts.iter().flat_map(|t| decoded_forms(t)).collect()
}

/// `text` as is, then percent-decoded again and again until it no longer
/// changes (at most [`DECODE_ROUNDS`] rounds), once with `+` kept and once
/// with `+` as a space (bn-oy72).
#[must_use]
pub fn decoded_forms(text: &[u8]) -> Vec<Vec<u8>> {
    let mut forms = vec![text.to_vec()];
    for plus in [false, true] {
        let mut now = text.to_vec();
        for _ in 0..DECODE_ROUNDS {
            let next = teapot_core::redact::percent_decode(&now, plus);
            if next == now {
                break;
            }
            forms.push(next.clone());
            now = next;
        }
    }
    forms
}

/// True when one of `forms` holds `value` (bn-oy72).
///
/// A value of [`MIN_SECRET_LEN`] bytes or more is held anywhere; a shorter one as a whole
/// word (a piece between bytes that are not ASCII letters or digits); a
/// short one that holds such a byte cannot be told apart that way, and is
/// always held. An empty value is never held.
#[must_use]
pub fn forms_hold(forms: &[Vec<u8>], value: &[u8]) -> bool {
    if value.is_empty() {
        false
    } else if value.len() >= MIN_SECRET_LEN {
        forms
            .iter()
            .any(|f| f.windows(value.len()).any(|w| w == value))
    } else if !value.iter().all(u8::is_ascii_alphanumeric) {
        true
    } else {
        forms.iter().any(|f| {
            f.split(|b| !b.is_ascii_alphanumeric())
                .any(|token| token == value)
        })
    }
}

/// True when `text` and a secret value overlap either way (bn-oy72).
///
/// The text holds the value ([`forms_hold`]), or the value holds the text,
/// each read raw and percent-decoded ([`decoded_forms`]). For a name made
/// from a captured field, so it never carries or is carried by a secret.
#[must_use]
pub fn overlaps(text: &[u8], values: &[&[u8]]) -> bool {
    let texts = decoded_forms(text);
    values.iter().filter(|v| !v.is_empty()).any(|v| {
        decoded_forms(v).iter().any(|form| {
            forms_hold(&texts, form)
                || texts
                    .iter()
                    .any(|t| !t.is_empty() && form.windows(t.len()).any(|w| w == t.as_slice()))
        })
    })
}

/// True when `mac` would store or send one of `values` (bn-oy72), read in
/// every form of [`literal_forms`].
///
/// A value of [`MIN_SECRET_LEN`] bytes or more is looked for anywhere. A
/// shorter one would match ordinary text as a substring, so each form is
/// split at every byte that is not an ASCII letter or digit, and a piece
/// equal to the value is a hit; a short value that holds such a byte cannot
/// be told apart that way, and is always a hit.
#[must_use]
pub fn literal_holds(mac: &Macro, values: &[&[u8]], secrets: &[SecretValue]) -> bool {
    // bn-1yqm (review th-3p9mvf): a value no secret holds sets nothing
    // aside, so the forms of `mac` itself are prepared once for all of them.
    let mut shared: Option<Vec<Vec<u8>>> = None;
    values.iter().filter(|v| !v.is_empty()).any(|v| {
        if secrets.iter().any(|s| s.value == *v) {
            // bn-39fr: the one place the value may stand is set aside.
            let forms = literal_forms(&mask_exempt(mac, v, secrets));
            forms_hold(&forms, v)
        } else {
            forms_hold(shared.get_or_insert_with(|| literal_forms(mac)), v)
        }
    })
}

/// True when a piece of text a feature derives from a captured flow may be
/// shown, printed, stored or kept (bn-oy72): neither it nor any piece of it
/// overlaps a secret, either way.
///
/// The text is read in every form of [`decoded_forms`], whole and split
/// at `/`, `?`, `&`, `=`, `;`, `,` and whitespace. It fails when a form
/// holds a secret ([`forms_hold`]: 4+ bytes anywhere, a shorter one as a
/// whole word or always when it holds a byte that is not a letter or
/// digit), or a secret (in any of its own decoded forms) holds the text or
/// a piece of it: a piece of 4+ bytes anywhere, a shorter one as a whole
/// word. A piece with no letter or digit discloses nothing.
#[must_use]
pub fn disclosure_safe(text: &[u8], secrets: &[&[u8]]) -> bool {
    let forms = decoded_forms(text);
    let mut pieces: Vec<&[u8]> = Vec::new();
    for form in &forms {
        pieces.push(form);
        pieces.extend(
            form.split(|&b| {
                matches!(b, b'/' | b'?' | b'&' | b'=' | b';' | b',') || b.is_ascii_whitespace()
            })
            .filter(|p| p.iter().any(u8::is_ascii_alphanumeric)),
        );
    }
    secrets.iter().filter(|s| !s.is_empty()).all(|secret| {
        let held = decoded_forms(secret);
        !held.iter().any(|s| forms_hold(&forms, s))
            && !pieces.iter().any(|piece| secret_holds(&held, piece))
    })
}

/// True when one of `held` (a secret's forms) holds `piece`: 4+ bytes
/// anywhere; a shorter piece by each of its words, as a whole word.
fn secret_holds(held: &[Vec<u8>], piece: &[u8]) -> bool {
    if piece.len() >= MIN_SECRET_LEN {
        return held
            .iter()
            .any(|s| s.windows(piece.len()).any(|w| w == piece));
    }
    piece
        .split(|b| !b.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .any(|word| {
            held.iter().any(|s| {
                s.split(|b| !b.is_ascii_alphanumeric())
                    .any(|token| token == word)
            })
        })
}
