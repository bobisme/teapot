//! Content sniffing: what a body is, from its bytes as well as its declared
//! `Content-Type` (plan 4, "Content understanding").
//!
//! [`sniff`] looks at the declared type and at most [`SNIFF_WINDOW`] bytes of
//! the (already decoded) body and returns a [`Sniff`]: the [`Kind`], the
//! charset for text, the GraphQL operation when there is one, and the kind
//! the header alone claimed, so a mislabelled body can be shown as such. The
//! content wins over the header: a JSON body labelled `text/html` is JSON.
//! Nothing is executed and nothing is parsed beyond what classification
//! needs; every scan is linear and bounded by the window.
//!
//! [`pretty::pretty`] then renders the text types for display.
//!
//! Owner: bn-3tf.

pub mod charset;
pub mod detect;
pub mod pretty;

#[cfg(test)]
mod tests;

use serde::Serialize;

pub use charset::{Charset, Text, decode_text};
pub use detect::{
    ContentType, Doubt, Readable, encoding_doubtful, graphql_root_fields, may_render_html,
    parse_content_type, readable_body, sniff,
};

use crate::flow::Headers;

/// Most body bytes [`sniff`] reads. A body longer than this is judged by its
/// prefix, and the verdict says so ([`Sniff::partial`]).
pub const SNIFF_WINDOW: usize = 64 * 1024;

/// What a body is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Kind {
    /// No bytes.
    Empty,
    /// JSON.
    Json,
    /// `application/x-www-form-urlencoded` pairs.
    Form,
    /// A multipart body (`multipart/form-data` and kin).
    Multipart {
        /// The boundary, from the header or the first line.
        boundary: Option<String>,
    },
    /// XML (including SVG and other `+xml` types).
    Xml,
    /// HTML (including XHTML).
    Html,
    /// A JSON Web Token (JWS compact form) as the whole body.
    Jwt,
    /// A JSON document wrapped in base64 as the whole body.
    Base64Json,
    /// A GraphQL request: JSON with a `query` (or a persisted-query
    /// extension), or a bare query document.
    #[serde(rename = "graphql")]
    GraphQl {
        /// `query`, `mutation` or `subscription`, when known.
        operation_type: Option<String>,
        /// The operation name, when there is one. Only GraphQL name
        /// characters, at most 128, so it is safe to print.
        operation_name: Option<String>,
    },
    /// Other text.
    Text,
    /// An image, recognised by its magic number (or, for the declared kind,
    /// by its type).
    Image {
        /// Which format.
        format: ImageFormat,
    },
    /// Binary data that is not a known image.
    Binary,
}

impl Kind {
    /// True for the kinds whose bytes are text.
    #[must_use]
    pub const fn is_text(&self) -> bool {
        !matches!(self, Self::Empty | Self::Image { .. } | Self::Binary)
    }

    /// For a GraphQL request, the label the flow list shows: the operation
    /// type and name (`mutation Login`), the type alone for an unnamed
    /// operation, the name alone for a persisted query, and `graphql` when
    /// neither is known. `None` for every other kind. Both parts are
    /// printable by construction (see [`Kind::GraphQl`]).
    #[must_use]
    pub fn graphql_label(&self) -> Option<String> {
        let Self::GraphQl {
            operation_type,
            operation_name,
        } = self
        else {
            return None;
        };
        Some(match (operation_type, operation_name) {
            (Some(t), Some(n)) => format!("{t} {n}"),
            (Some(x), None) | (None, Some(x)) => x.clone(),
            (None, None) => "graphql".to_owned(),
        })
    }

    /// The kind's name, as in JSON (`json`, `graphql`, ...).
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Json => "json",
            Self::Form => "form",
            Self::Multipart { .. } => "multipart",
            Self::Xml => "xml",
            Self::Html => "html",
            Self::Jwt => "jwt",
            Self::Base64Json => "base64_json",
            Self::GraphQl { .. } => "graphql",
            Self::Text => "text",
            Self::Image { .. } => "image",
            Self::Binary => "binary",
        }
    }
}

/// Image formats recognised by magic number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageFormat {
    /// PNG.
    Png,
    /// JPEG.
    Jpeg,
    /// GIF.
    Gif,
    /// WebP.
    Webp,
    /// BMP.
    Bmp,
    /// ICO or CUR.
    Ico,
    /// AVIF.
    Avif,
    /// HEIC or HEIF.
    Heic,
    /// TIFF.
    Tiff,
    /// A declared `image/*` type with no magic to go by.
    Other,
}

/// The verdict on a body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Sniff {
    /// What the content is.
    pub kind: Kind,
    /// What the `Content-Type` alone claims; `None` without a header, or for
    /// types that claim nothing (`application/octet-stream`).
    pub declared: Option<Kind>,
    /// The charset for a text kind: BOM, then the header's `charset`, then a
    /// charset the document declares, then UTF-8 if the bytes are UTF-8, else
    /// windows-1252.
    pub charset: Option<Charset>,
    /// A byte order mark of this many bytes starts the body.
    pub bom_len: usize,
    /// The body was longer than [`SNIFF_WINDOW`], so only its prefix was read.
    pub partial: bool,
}

impl Sniff {
    /// The declared type names a different kind than the content shows (a
    /// JSON body labelled `text/html`). Differences that are not a
    /// contradiction, such as text declared and JSON found, are not counted.
    #[must_use]
    pub fn mislabelled(&self) -> bool {
        let Some(declared) = &self.declared else {
            return false;
        };
        let same = std::mem::discriminant(declared) == std::mem::discriminant(&self.kind);
        let refines = matches!(declared, Kind::Text) && self.kind.is_text();
        let image_kin = matches!(
            (declared, &self.kind),
            (Kind::Image { .. }, Kind::Image { .. })
        );
        let graphql_in_json =
            matches!(declared, Kind::Json) && matches!(self.kind, Kind::GraphQl { .. });
        let empty = matches!(self.kind, Kind::Empty);
        !(same || refines || image_kin || graphql_in_json || empty)
    }

    /// The body as text in its charset, at most `max` bytes, without the
    /// byte order mark. `None` for a kind that is not text.
    #[must_use]
    pub fn text(&self, body: &[u8], max: usize) -> Option<Text> {
        let charset = self.charset.as_ref()?;
        let body = body.get(self.bom_len..).unwrap_or_default();
        Some(decode_text(body, charset, max))
    }
}

/// Sniff a message body with the message's `Content-Type` (the first one, as
/// RFC 9110 gives no rule for several and browsers take one).
#[must_use]
pub fn sniff_message(headers: &Headers, body: &[u8]) -> Sniff {
    sniff(headers.get(b"content-type"), body)
}
