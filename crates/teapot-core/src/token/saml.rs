//! SAML messages in the token workbench (plan 9.14): find them in a flow,
//! decode them (base64, and deflate for the redirect binding), read what
//! they say, and encode them again.
//!
//! Owner: bn-1hm9b. Edits and the attack variants build on [`Saml`] and
//! [`Summary`] (bn-3pnkd and the bones after it).
//!
//! # Where a message is looked for
//!
//! A `SAMLRequest` or `SAMLResponse` parameter in the request's query (HTTP
//! redirect binding: deflated, then base64, then URL-encoded), in a
//! URL-encoded request body (POST binding: base64, then URL-encoded), in
//! the query of a response's `Location` header (a redirect the `IdP` or SP
//! sends), and in an `<input name="SAMLResponse" value="...">` of a response
//! page (the auto-submitted form of the POST binding: base64, HTML-escaped).
//! The same text in two places is one message. Messages are numbered from 1
//! in that order.
//!
//! # Round trip
//!
//! [`Saml`] keeps the parameter's text as it stood on the wire. Encoding
//! the XML it decoded to gives that text back, byte for byte
//! ([`Saml::encode`]): deflate output is not reproducible (two encoders
//! write two streams for one document), so a message nobody changed is not
//! compressed again. An edited document is encoded in the message's own
//! binding.
//!
//! # The XML reader and its limits
//!
//! `roxmltree` (no dependencies; MIT OR Apache-2.0). A `DOCTYPE` is
//! refused before the parser sees it and by the parser's own default, so no
//! entity is ever declared or expanded; no resolver is set, so nothing
//! external is ever fetched. The document is at most [`MAX_XML`] bytes
//! (the deflate decoder stops there, so a bomb is never inflated), has at
//! most [`MAX_NODES`] nodes, nests at most [`MAX_DEPTH`] deep, and no
//! attribute value is over [`MAX_ATTRIBUTE`] bytes. The tree is read
//! without recursion.
//!
//! Elements are matched by namespace and local name, never by prefix, so a
//! prefix that stands for another namespace is not mistaken for SAML.
//!
//! # What output may hold
//!
//! Only [`Summary`]: identifiers, times, names and algorithms, each string
//! cut to [`MAX_SHOWN`] characters and passed through the redactor's text
//! rule (the export rules). Signature values, certificates, encrypted
//! blocks, attribute values and session indexes are never copied: their
//! presence and sizes are.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::alphabet::STANDARD as ALPHABET;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use roxmltree::{Document, Node, ParsingOptions};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

use super::select::Message;
use crate::decode::flate::decode_raw_deflate;
use crate::decode::{Status, TruncationReason};
use crate::html;
use crate::redact::{Redactor, cut_for_message, percent_decode};

/// Most bytes of decoded XML.
pub const MAX_XML: usize = 1024 * 1024;
/// Most bytes of a parameter's text (base64 of [`MAX_XML`] is 1.4 MiB).
pub const MAX_PARAM: usize = 2 * 1024 * 1024;
/// Most nodes (elements, text, comments) of a document.
pub const MAX_NODES: u32 = 20_000;
/// Deepest element nesting.
pub const MAX_DEPTH: usize = 64;
/// Longest attribute value, in bytes.
pub const MAX_ATTRIBUTE: usize = 16 * 1024;
/// Most characters of a string shown.
pub const MAX_SHOWN: usize = 256;
/// Most items of each list of a [`Summary`].
pub const MAX_ITEMS: usize = 16;
/// Most messages one flow lists.
pub const MAX_MESSAGES: usize = 8;

const NS_PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const NS_ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";

/// Why a message is refused. Fixed words: never the message's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SamlError {
    /// The parameter is longer than [`MAX_PARAM`].
    #[error("the SAML parameter is longer than {MAX_PARAM} bytes")]
    ParamTooLarge,
    /// The parameter is not base64.
    #[error("the SAML parameter is not base64")]
    NotBase64,
    /// The parameter is not deflate data.
    #[error("the SAML parameter is neither XML nor a deflate stream")]
    NotDeflate,
    /// The document is longer than [`MAX_XML`] bytes.
    #[error("the SAML document is longer than {MAX_XML} bytes")]
    TooLarge,
    /// The document is not UTF-8.
    #[error("the SAML document is not UTF-8")]
    NotUtf8,
    /// The document has a `DOCTYPE` or an entity declaration.
    #[error("the SAML document has a DOCTYPE or an entity declaration; it is refused, not read")]
    Dtd,
    /// More than [`MAX_NODES`] nodes.
    #[error("the SAML document has more than {MAX_NODES} nodes")]
    TooManyNodes,
    /// Nested deeper than [`MAX_DEPTH`].
    #[error("the SAML document nests deeper than {MAX_DEPTH} elements")]
    TooDeep,
    /// An attribute value over [`MAX_ATTRIBUTE`] bytes.
    #[error("an attribute of the SAML document is longer than {MAX_ATTRIBUTE} bytes")]
    AttributeTooLarge,
    /// Not well-formed XML (or an entity reference it cannot resolve).
    #[error("the SAML document is not well-formed XML")]
    NotXml,
}

/// `SAMLRequest` or `SAMLResponse`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Param {
    /// `SAMLRequest`.
    Request,
    /// `SAMLResponse`.
    Response,
}

impl Param {
    /// The parameter's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Request => "SAMLRequest",
            Self::Response => "SAMLResponse",
        }
    }
}

/// Where a message stood in a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// The request's query.
    RequestQuery,
    /// A URL-encoded request body.
    RequestForm,
    /// The query of a response's `Location`.
    ResponseLocation,
    /// A form of a response page.
    ResponsePage,
}

impl Place {
    /// For output: `request query`, ...
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::RequestQuery => "request query",
            Self::RequestForm => "request form",
            Self::ResponseLocation => "response location",
            Self::ResponsePage => "response page form",
        }
    }

    /// The binding that carries a message here.
    #[must_use]
    pub const fn binding(self) -> Binding {
        match self {
            Self::RequestQuery | Self::ResponseLocation => Binding::Redirect,
            Self::RequestForm | Self::ResponsePage => Binding::Post,
        }
    }

    /// Whether the text is URL-encoded (not for an HTML attribute value).
    const fn url_encoded(self) -> bool {
        !matches!(self, Self::ResponsePage)
    }
}

/// The SAML binding of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binding {
    /// HTTP redirect: in a URL.
    Redirect,
    /// HTTP POST: in a form.
    Post,
}

impl Binding {
    /// For output.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Redirect => "redirect",
            Self::Post => "post",
        }
    }
}

/// A message found in a flow, not yet decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// Which parameter.
    pub param: Param,
    /// Where it stood.
    pub place: Place,
    /// The parameter's text as on the wire (a credential: never shown).
    pub raw: String,
    /// Whether the same URL carries `Signature` and `SigAlg` (the redirect
    /// binding signs the query, not the document).
    pub query_signed: bool,
    /// Whether a `RelayState` stood beside it.
    pub relay_state: bool,
}

/// What a search of a flow found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Search {
    /// The messages, numbered from 1 in this order.
    pub candidates: Vec<Candidate>,
    /// What could not be read whole, in words.
    pub gaps: Vec<String>,
}

fn pairs(text: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    text.split(|&b| b == b'&').filter_map(|pair| {
        let at = pair.iter().position(|&b| b == b'=')?;
        Some((&pair[..at], &pair[at + 1..]))
    })
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A parameter name as the receiving URL or form parser reads it: once
/// percent-decoded (`%53AMLResponse` is `SAMLResponse`).
fn name_of(key: &[u8]) -> Vec<u8> {
    percent_decode(key, true)
}

fn from_pairs(text: &[u8], place: Place, out: &mut Search) {
    let named: Vec<(Vec<u8>, &[u8])> = pairs(text).map(|(k, v)| (name_of(k), v)).collect();
    let has = |name: &[u8]| named.iter().any(|(k, _)| k == name);
    let (query_signed, relay_state) = (has(b"Signature") && has(b"SigAlg"), has(b"RelayState"));
    for (key, value) in &named {
        let param = match key.as_slice() {
            b"SAMLRequest" => Param::Request,
            b"SAMLResponse" => Param::Response,
            _ => continue,
        };
        push(
            out,
            Candidate {
                param,
                place,
                raw: lossy(value),
                query_signed,
                relay_state,
            },
        );
    }
}

/// Keeps `candidate` unless the same message is listed. A message past
/// [`MAX_MESSAGES`] is not kept and the search says so (a gap), so a flow
/// with more is never reported as read whole.
fn push(out: &mut Search, candidate: Candidate) {
    if out
        .candidates
        .iter()
        .any(|c| c.param == candidate.param && c.raw == candidate.raw)
    {
        return;
    }
    if out.candidates.len() < MAX_MESSAGES {
        out.candidates.push(candidate);
    } else {
        let gap = format!("more than {MAX_MESSAGES} SAML messages; the rest are not listed");
        if !out.gaps.contains(&gap) {
            out.gaps.push(gap);
        }
    }
}

fn query_of(target: &[u8]) -> &[u8] {
    let end = target
        .iter()
        .position(|&b| b == b'#')
        .unwrap_or(target.len());
    let target = &target[..end];
    target
        .iter()
        .position(|&b| b == b'?')
        .map_or(&[][..], |at| &target[at + 1..])
}

fn is_form(headers: &crate::flow::Headers) -> bool {
    headers.get(b"content-type").is_some_and(|v| {
        String::from_utf8_lossy(v)
            .to_ascii_lowercase()
            .contains("x-www-form-urlencoded")
    })
}

fn note_gap(out: &mut Search, who: &str, m: &Message<'_>) {
    if m.pending {
        out.gaps.push(format!("the {who} is still open"));
    } else if m.body.is_some() && !m.body_whole {
        out.gaps.push(format!("the {who} body was not read whole"));
    }
}

/// Finds the SAML messages of a flow, in the order of the module's docs.
#[must_use]
pub fn find(request: Message<'_>, response: Option<Message<'_>>) -> Search {
    let mut out = Search::default();
    if let Some(target) = request.target {
        from_pairs(query_of(target), Place::RequestQuery, &mut out);
    }
    note_gap(&mut out, "request", &request);
    if let Some(body) = request.body
        && is_form(request.headers)
    {
        from_pairs(body, Place::RequestForm, &mut out);
    }
    if let Some(response) = response {
        note_gap(&mut out, "response", &response);
        for location in response.headers.get_all(b"location") {
            from_pairs(query_of(location), Place::ResponseLocation, &mut out);
        }
        // Names are read as the HTML parser reads them (entities decoded),
        // so a raw text search for `SAML` would miss `&#83;AMLResponse`:
        // any page with an `<input` is parsed (bounded by the body cap).
        if let Some(body) = response.body
            && body.windows(6).any(|w| w.eq_ignore_ascii_case(b"<input"))
        {
            page_inputs(body, &mut out);
        }
    }
    out
}

fn page_inputs(body: &[u8], out: &mut Search) {
    let Ok(base) = Url::parse("http://localhost/") else {
        return;
    };
    let limits = html::Limits::default();
    let page = html::Document::parse(body, &base, &limits);
    if page.cut().is_some() {
        out.gaps
            .push("the response page was cut by the HTML reader's limits".to_owned());
    }
    let relay_state = !page.field_values("RelayState").is_empty();
    for param in [Param::Request, Param::Response] {
        let values = page.field_values(param.name());
        if values.len() >= limits.max_selected {
            out.gaps.push(format!(
                "the response page has {} or more {} fields; the rest are not read",
                limits.max_selected,
                param.name()
            ));
        }
        for value in values {
            push(
                out,
                Candidate {
                    param,
                    place: Place::ResponsePage,
                    raw: value,
                    query_signed: false,
                    relay_state,
                },
            );
        }
    }
}

const fn engine() -> GeneralPurpose {
    GeneralPurpose::new(
        &ALPHABET,
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
    )
}

/// A message decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml {
    /// Which parameter.
    pub param: Param,
    /// Where it stood.
    pub place: Place,
    /// Whether the document was deflated.
    pub deflated: bool,
    /// The document, as bytes.
    pub xml: Vec<u8>,
    /// Whether the query carried `Signature` and `SigAlg`.
    pub query_signed: bool,
    /// Whether a `RelayState` stood beside it.
    pub relay_state: bool,
    raw: String,
}

impl Candidate {
    /// Decodes the parameter: URL-decoding, base64, and deflate when the
    /// result is not XML.
    ///
    /// # Errors
    ///
    /// A [`SamlError`] when the text is too long, not base64, not deflate
    /// data, or inflates past [`MAX_XML`]. The document is not read here.
    pub fn decode(&self) -> Result<Saml, SamlError> {
        if self.raw.len() > MAX_PARAM {
            return Err(SamlError::ParamTooLarge);
        }
        let text = if self.place.url_encoded() {
            percent_decode(self.raw.as_bytes(), false)
        } else {
            self.raw.clone().into_bytes()
        };
        let compact: Vec<u8> = text
            .into_iter()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        let bytes = engine()
            .decode(&compact)
            .map_err(|_| SamlError::NotBase64)?;
        let (xml, deflated) = if starts_like_xml(&bytes) {
            (bytes, false)
        } else {
            let (xml, status) =
                decode_raw_deflate(&bytes, MAX_XML + 1, TruncationReason::OutputLimit);
            match status {
                Status::Complete => (xml, true),
                Status::Truncated { .. } => return Err(SamlError::TooLarge),
                Status::Malformed { .. } | Status::WindowTooLarge { .. } => {
                    return Err(SamlError::NotDeflate);
                }
            }
        };
        if xml.len() > MAX_XML {
            return Err(SamlError::TooLarge);
        }
        Ok(Saml {
            param: self.param,
            place: self.place,
            deflated,
            xml,
            query_signed: self.query_signed,
            relay_state: self.relay_state,
            raw: self.raw.clone(),
        })
    }
}

fn starts_like_xml(bytes: &[u8]) -> bool {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'<')
}

fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 8);
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

impl Saml {
    /// The parameter's text for `xml`, in this message's own binding.
    ///
    /// `xml` equal to the decoded document gives the original text, byte
    /// for byte. Another document is deflated when this one was, then
    /// base64, then URL-encoded where the original was.
    ///
    /// # Errors
    ///
    /// [`SamlError::TooLarge`] for a document over [`MAX_XML`] bytes.
    pub fn encode(&self, xml: &[u8]) -> Result<String, SamlError> {
        if xml == self.xml {
            return Ok(self.raw.clone());
        }
        if xml.len() > MAX_XML {
            return Err(SamlError::TooLarge);
        }
        let packed = if self.deflated {
            use std::io::Write as _;
            let mut enc =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(xml).map_err(|_| SamlError::NotDeflate)?;
            enc.finish().map_err(|_| SamlError::NotDeflate)?
        } else {
            xml.to_vec()
        };
        let text = base64::engine::general_purpose::STANDARD.encode(packed);
        Ok(if self.place.url_encoded() {
            percent_encode(&text)
        } else {
            text
        })
    }

    /// The binding that carries this message.
    #[must_use]
    pub const fn binding(&self) -> Binding {
        self.place.binding()
    }

    /// What the document says ([`summarize`]).
    ///
    /// # Errors
    ///
    /// As [`summarize`].
    pub fn summary(&self) -> Result<Summary, SamlError> {
        summarize(&self.xml)
    }
}

/// One `Signature` element.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SignatureInfo {
    /// The element it is a child of (`Response`, `Assertion`, ...).
    pub on: String,
    /// The `URI` of each `Reference` it signs.
    pub references: Vec<String>,
    /// Its `SignatureMethod` algorithm.
    pub signature_method: Option<String>,
    /// Its first `DigestMethod` algorithm.
    pub digest_method: Option<String>,
}

/// One `SubjectConfirmation`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Confirmation {
    /// Its `Method`.
    pub method: Option<String>,
    /// The data's `Recipient`.
    pub recipient: Option<String>,
    /// The data's `NotOnOrAfter`.
    pub not_on_or_after: Option<String>,
    /// The data's `InResponseTo`.
    pub in_response_to: Option<String>,
}

/// One assertion.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AssertionInfo {
    /// The element it is a child of (`Response`: where it belongs).
    pub parent: String,
    /// Its `ID`.
    pub id: Option<String>,
    /// Its issuer.
    pub issuer: Option<String>,
    /// The subject's `NameID`.
    pub name_id: Option<String>,
    /// The `NameID`'s `Format`.
    pub name_id_format: Option<String>,
    /// Whether the subject is an `EncryptedID` (not readable here).
    pub encrypted_name_id: bool,
    /// The subject confirmations.
    pub confirmations: Vec<Confirmation>,
    /// `Conditions` `NotBefore`.
    pub not_before: Option<String>,
    /// `Conditions` `NotOnOrAfter`.
    pub not_on_or_after: Option<String>,
    /// The audiences of the audience restrictions.
    pub audiences: Vec<String>,
    /// The `AuthnStatement` `AuthnInstant`.
    pub authn_instant: Option<String>,
    /// The names of the attributes (never their values).
    pub attributes: Vec<String>,
    /// Whether the assertion carries its own `Signature`.
    pub signed: bool,
}

/// What a SAML document says. Strings are cut and redacted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Summary {
    /// `AuthnRequest`, `Response`, `LogoutRequest`, `LogoutResponse` or
    /// `other`.
    pub message_type: String,
    /// The root's `ID`.
    pub id: Option<String>,
    /// The root's issuer.
    pub issuer: Option<String>,
    /// `Destination`.
    pub destination: Option<String>,
    /// `InResponseTo`.
    pub in_response_to: Option<String>,
    /// `IssueInstant`.
    pub issue_instant: Option<String>,
    /// The status code's value.
    pub status: Option<String>,
    /// An `AuthnRequest`'s `AssertionConsumerServiceURL`.
    pub acs_url: Option<String>,
    /// Every `Signature` of the document, anywhere.
    pub signatures: Vec<SignatureInfo>,
    /// How many `Signature` elements there are (may exceed the list).
    pub signature_count: usize,
    /// The assertions, anywhere in the document.
    pub assertions: Vec<AssertionInfo>,
    /// How many `Assertion` elements there are (may exceed the list).
    pub assertion_count: usize,
    /// How many `EncryptedAssertion` elements there are.
    pub encrypted_assertions: usize,
    /// The size of the document in bytes.
    pub bytes: usize,
    /// Whether a list above was cut at 16 items: the document holds
    /// more than is listed (the counts say how many signatures and
    /// assertions).
    pub truncated: bool,
}

struct Reader {
    redactor: Redactor,
    /// Set when a list was cut at [`MAX_ITEMS`].
    cut: std::cell::Cell<bool>,
}

impl Reader {
    /// At most [`MAX_ITEMS`] of `items`; notes when more were there.
    fn capped<T>(&self, items: impl Iterator<Item = T>) -> Vec<T> {
        let mut kept: Vec<T> = items.take(MAX_ITEMS + 1).collect();
        if kept.len() > MAX_ITEMS {
            kept.truncate(MAX_ITEMS);
            self.cut.set(true);
        }
        kept
    }

    fn shown(&self, text: &str) -> String {
        // Redact first, then cut (bn-13yf): a cut text can lose the `@` or
        // the name that makes a secret recognisable.
        cut_for_message(&self.redactor.text(text), MAX_SHOWN)
    }
}

fn is(node: Node<'_, '_>, ns: &str, local: &str) -> bool {
    node.is_element() && node.tag_name().name() == local && node.tag_name().namespace() == Some(ns)
}

fn child<'a, 'i>(node: Node<'a, 'i>, ns: &str, local: &str) -> Option<Node<'a, 'i>> {
    node.children().find(|c| is(*c, ns, local))
}

fn text_of(node: Node<'_, '_>) -> Option<String> {
    let text: String = node
        .children()
        .filter(Node::is_text)
        .filter_map(|t| t.text())
        .collect();
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

fn refuse_markup(text: &str) -> Result<(), SamlError> {
    if text.contains("<!DOCTYPE") || text.contains("<!ENTITY") {
        return Err(SamlError::Dtd);
    }
    Ok(())
}

const fn map_parse(error: &roxmltree::Error) -> SamlError {
    match error {
        roxmltree::Error::DtdDetected => SamlError::Dtd,
        roxmltree::Error::NodesLimitReached => SamlError::TooManyNodes,
        _ => SamlError::NotXml,
    }
}

/// Reads a document and says what it holds.
///
/// # Errors
///
/// A [`SamlError`] for a document that is over a limit, has a `DOCTYPE`, or
/// is not well-formed. Nothing is fetched and no entity is expanded.
pub fn summarize(xml: &[u8]) -> Result<Summary, SamlError> {
    if xml.len() > MAX_XML {
        return Err(SamlError::TooLarge);
    }
    let text = std::str::from_utf8(xml).map_err(|_| SamlError::NotUtf8)?;
    refuse_markup(text)?;
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_NODES,
        ..ParsingOptions::default()
    };
    let doc = Document::parse_with_options(text, options).map_err(|e| map_parse(&e))?;
    check_shape(&doc)?;
    let reader = Reader {
        redactor: Redactor::standard(),
        cut: std::cell::Cell::new(false),
    };
    Ok(read(&doc, &reader, xml.len()))
}

/// Depth and attribute size, one pass, no recursion: a parent comes before
/// its children in document order, so a depth is its parent's plus one.
fn check_shape(doc: &Document<'_>) -> Result<(), SamlError> {
    let mut depth: Vec<u16> = vec![0; doc.descendants().count() + 1];
    for node in doc.descendants() {
        let at = node.id().get_usize();
        let d = node.parent().map_or(0, |p| depth[p.id().get_usize()] + 1);
        depth[at] = d;
        if usize::from(d) > MAX_DEPTH {
            return Err(SamlError::TooDeep);
        }
        if node.is_element() && node.attributes().any(|a| a.value().len() > MAX_ATTRIBUTE) {
            return Err(SamlError::AttributeTooLarge);
        }
    }
    Ok(())
}

fn read(doc: &Document<'_>, r: &Reader, bytes: usize) -> Summary {
    let root = doc.root_element();
    let attr = |n: Node<'_, '_>, name: &str| n.attribute(name).map(|v| r.shown(v));
    let message_type = [
        "AuthnRequest",
        "Response",
        "LogoutRequest",
        "LogoutResponse",
    ]
    .into_iter()
    .find(|t| is(root, NS_PROTOCOL, t))
    .unwrap_or("other")
    .to_owned();
    let mut s = Summary {
        message_type,
        id: attr(root, "ID"),
        destination: attr(root, "Destination"),
        in_response_to: attr(root, "InResponseTo"),
        issue_instant: attr(root, "IssueInstant"),
        acs_url: attr(root, "AssertionConsumerServiceURL"),
        issuer: child(root, NS_ASSERTION, "Issuer")
            .and_then(text_of)
            .map(|t| r.shown(&t)),
        bytes,
        ..Summary::default()
    };
    s.status = child(root, NS_PROTOCOL, "Status")
        .and_then(|st| child(st, NS_PROTOCOL, "StatusCode"))
        .and_then(|c| attr(c, "Value"));
    for node in doc.descendants().filter(Node::is_element) {
        if is(node, NS_DSIG, "Signature") {
            s.signature_count += 1;
            if s.signatures.len() < MAX_ITEMS {
                s.signatures.push(signature(node, r));
            }
        } else if is(node, NS_ASSERTION, "Assertion") {
            s.assertion_count += 1;
            if s.assertions.len() < MAX_ITEMS {
                s.assertions.push(assertion(node, r));
            }
        } else if is(node, NS_ASSERTION, "EncryptedAssertion") {
            s.encrypted_assertions += 1;
        }
    }
    s.truncated = r.cut.get()
        || s.signature_count > s.signatures.len()
        || s.assertion_count > s.assertions.len();
    s
}

fn parent_name(node: Node<'_, '_>, r: &Reader) -> String {
    node.parent()
        .filter(Node::is_element)
        .map_or_else(String::new, |p| {
            let known = [
                "Response",
                "Assertion",
                "AuthnRequest",
                "LogoutRequest",
                "LogoutResponse",
                "Extensions",
                "Advice",
                "Object",
            ];
            let name = p.tag_name().name();
            if known.contains(&name) {
                name.to_owned()
            } else {
                r.shown(name)
            }
        })
}

fn signature(node: Node<'_, '_>, r: &Reader) -> SignatureInfo {
    let info = child(node, NS_DSIG, "SignedInfo");
    let algorithm =
        |n: Option<Node<'_, '_>>| n.and_then(|n| n.attribute("Algorithm")).map(|a| r.shown(a));
    SignatureInfo {
        on: parent_name(node, r),
        references: r.capped(
            info.into_iter()
                .flat_map(|i| i.children().filter(|c| is(*c, NS_DSIG, "Reference")))
                .map(|c| c.attribute("URI").map_or_else(String::new, |u| r.shown(u))),
        ),
        signature_method: algorithm(info.and_then(|i| child(i, NS_DSIG, "SignatureMethod"))),
        digest_method: algorithm(
            info.and_then(|i| child(i, NS_DSIG, "Reference"))
                .and_then(|c| child(c, NS_DSIG, "DigestMethod")),
        ),
    }
}

fn assertion(node: Node<'_, '_>, r: &Reader) -> AssertionInfo {
    let attr = |n: Node<'_, '_>, name: &str| n.attribute(name).map(|v| r.shown(v));
    let mut a = AssertionInfo {
        parent: parent_name(node, r),
        id: attr(node, "ID"),
        issuer: child(node, NS_ASSERTION, "Issuer")
            .and_then(text_of)
            .map(|t| r.shown(&t)),
        signed: child(node, NS_DSIG, "Signature").is_some(),
        ..AssertionInfo::default()
    };
    if let Some(subject) = child(node, NS_ASSERTION, "Subject") {
        if let Some(id) = child(subject, NS_ASSERTION, "NameID") {
            a.name_id = text_of(id).map(|t| r.shown(&t));
            a.name_id_format = attr(id, "Format");
        }
        a.encrypted_name_id = child(subject, NS_ASSERTION, "EncryptedID").is_some();
        for c in r.capped(
            subject
                .children()
                .filter(|c| is(*c, NS_ASSERTION, "SubjectConfirmation")),
        ) {
            let data = child(c, NS_ASSERTION, "SubjectConfirmationData");
            a.confirmations.push(Confirmation {
                method: attr(c, "Method"),
                recipient: data.and_then(|d| attr(d, "Recipient")),
                not_on_or_after: data.and_then(|d| attr(d, "NotOnOrAfter")),
                in_response_to: data.and_then(|d| attr(d, "InResponseTo")),
            });
        }
    }
    if let Some(c) = child(node, NS_ASSERTION, "Conditions") {
        a.not_before = attr(c, "NotBefore");
        a.not_on_or_after = attr(c, "NotOnOrAfter");
        a.audiences = r.capped(
            c.children()
                .filter(|n| is(*n, NS_ASSERTION, "AudienceRestriction"))
                .flat_map(|n| n.children().filter(|n| is(*n, NS_ASSERTION, "Audience")))
                .filter_map(text_of)
                .map(|t| r.shown(&t)),
        );
    }
    a.authn_instant =
        child(node, NS_ASSERTION, "AuthnStatement").and_then(|s| attr(s, "AuthnInstant"));
    a.attributes = r.capped(
        child(node, NS_ASSERTION, "AttributeStatement")
            .into_iter()
            .flat_map(|s| s.children().filter(|n| is(*n, NS_ASSERTION, "Attribute")))
            .filter_map(|n| n.attribute("Name"))
            .map(|n| r.shown(n)),
    );
    a
}

#[cfg(test)]
mod tests;
