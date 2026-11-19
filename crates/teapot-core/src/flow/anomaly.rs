//! Anomalies recorded on a flow: bare LF, whitespace before the colon, obsolete
//! folding, invalid characters, duplicate headers, and the framing reasons.
//!
//! Capture is tolerant (plan 6.2): an odd head is kept, and each oddity is
//! recorded here rather than rejected. Each message carries its own list
//! (`anomalies` on the request and response), in the order found.
//!
//! [`AnomalyKind`] is a closed list of names so it can be a store column and a
//! filter value. It is `#[non_exhaustive]`: the codec (bn-136, bn-3gj) adds the
//! kinds it detects, and consumers must accept kinds they do not know.
//!
//! Owner: bn-2at (the type). The codec (bn-136, bn-3gj) adds the variants it
//! detects.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

name_enum! {
    /// What was odd. The JSON and store form is the snake-case name.
    #[non_exhaustive]
    pub enum AnomalyKind {
        /// A line ended with LF and no CR.
        BareLf = "bare_lf",
        /// Space or tab between a header name and its colon.
        WhitespaceBeforeColon = "whitespace_before_colon",
        /// A header line continued on the next line (obs-fold).
        ObsoleteLineFolding = "obsolete_line_folding",
        /// A byte not allowed in a header name.
        InvalidHeaderNameByte = "invalid_header_name_byte",
        /// A control byte (other than tab) in a header value.
        InvalidHeaderValueByte = "invalid_header_value_byte",
        /// A header line with no colon.
        MissingColon = "missing_colon",
        /// A header line with nothing before the colon.
        EmptyHeaderName = "empty_header_name",
        /// A request or status line that does not have the expected form.
        InvalidStartLine = "invalid_start_line",
        /// A byte not allowed in the request target.
        InvalidTargetByte = "invalid_target_byte",
        /// A header that should appear once appeared again. `header` is the
        /// index of the repeat.
        DuplicateHeader = "duplicate_header",
        /// Several `Content-Length` values that agree; forwarded and noted.
        RepeatedContentLength = "repeated_content_length",
        /// `Content-Length` values that disagree. Framing is ambiguous.
        ConflictingContentLength = "conflicting_content_length",
        /// A `Content-Length` that is not a decimal number. Framing is ambiguous.
        InvalidContentLength = "invalid_content_length",
        /// `Content-Length` together with `Transfer-Encoding`. Framing is ambiguous.
        ContentLengthWithTransferEncoding = "content_length_with_transfer_encoding",
        /// A `Transfer-Encoding` the proxy cannot frame (for a request, one
        /// whose last coding is not `chunked`). Framing is ambiguous.
        UnsupportedTransferEncoding = "unsupported_transfer_encoding",
        /// A chunk-size line that does not parse. Framing is ambiguous.
        InvalidChunkSize = "invalid_chunk_size",
        /// The head was longer than the configured limit (64 KB by default).
        HeadTooLarge = "head_too_large",
        /// More header lines than the configured limit (256 by default).
        TooManyHeaders = "too_many_headers",
        /// Empty lines before the start line (bn-136).
        LeadingEmptyLine = "leading_empty_line",
        /// A start-line delimiter that is not exactly one space, or whitespace
        /// at the start or end of the start line (bn-136).
        StartLineWhitespace = "start_line_whitespace",
        /// A request target whose form does not suit the method: `CONNECT`
        /// without authority-form, authority-form or `*` with another method,
        /// or a target of no recognised form (bn-136).
        TargetFormMismatch = "target_form_mismatch",
        /// A control byte (other than tab) in a reason phrase (bn-136).
        InvalidReasonByte = "invalid_reason_byte",
        /// The start line was longer than the configured limit (bn-136).
        StartLineTooLong = "start_line_too_long",
        /// `Transfer-Encoding` in an HTTP/1.0 message, which RFC 9112 6.1
        /// says must be treated as faulty framing (bn-3gj).
        TransferEncodingInHttp10 = "transfer_encoding_in_http10",
        /// A `CONNECT` request that declares content: bytes after its head
        /// could be read as body or as tunnel data (bn-3gj).
        ConnectWithContent = "connect_with_content",
        /// A chunk-size line carried extensions; tolerated and noted once
        /// per body (bn-3gj).
        ChunkExtension = "chunk_extension",
        /// A chunk extension that does not follow the RFC 9112 grammar
        /// (bn-3gj).
        InvalidChunkExtension = "invalid_chunk_extension",
        /// Chunk extensions longer than the configured limit (bn-3gj).
        ChunkExtensionTooLong = "chunk_extension_too_long",
        /// Chunk data, or a trailer line, not followed by exactly CRLF
        /// (bn-3gj).
        MissingChunkCrlf = "missing_chunk_crlf",
        /// A trailer section over the head limits (bn-3gj).
        TrailersTooLarge = "trailers_too_large",
    }
}

impl AnomalyKind {
    /// True when this oddity leaves the message without one unambiguous
    /// framing. Such a message is never forwarded: the flow is kept with its
    /// bytes and marked `malformed` (plan 6.2). Every other kind is forwarded
    /// and noted.
    #[must_use]
    pub const fn breaks_framing(self) -> bool {
        matches!(
            self,
            Self::ConflictingContentLength
                | Self::InvalidContentLength
                | Self::ContentLengthWithTransferEncoding
                | Self::UnsupportedTransferEncoding
                | Self::InvalidChunkSize
                | Self::InvalidStartLine
                | Self::HeadTooLarge
                | Self::TooManyHeaders
                | Self::StartLineTooLong
                | Self::TransferEncodingInHttp10
                | Self::ConnectWithContent
                | Self::InvalidChunkExtension
                | Self::ChunkExtensionTooLong
                | Self::MissingChunkCrlf
                | Self::TrailersTooLarge
        )
    }

    /// [`Self::breaks_framing`] for a request head. A request also refuses
    /// forwarding on header-line oddities that a server must reject (RFC
    /// 9112 sections 2.2 and 5): whitespace before the colon
    /// (`Transfer-Encoding : chunked` is a classic smuggling vector), a line
    /// with no colon, obsolete folding, a bare LF, and an empty or invalid
    /// header name. In a response these are recorded and tolerated (bn-3gj).
    #[must_use]
    pub const fn breaks_request_framing(self) -> bool {
        self.breaks_framing()
            || matches!(
                self,
                Self::WhitespaceBeforeColon
                    | Self::MissingColon
                    | Self::ObsoleteLineFolding
                    | Self::BareLf
                    | Self::EmptyHeaderName
                    | Self::InvalidHeaderNameByte
            )
    }
}

/// One oddity, with where it was found.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct Anomaly {
    /// What was odd.
    pub kind: AnomalyKind,
    /// Byte offset in the message as received where it was found: into the
    /// raw head for head anomalies, from the start of the body for framing
    /// anomalies found in the body (a chunk size). Null when not tied to one
    /// place.
    pub offset: Option<u64>,
    /// Index into the message's header list of the header concerned, when
    /// there is one.
    pub header: Option<u32>,
}

impl Anomaly {
    /// An anomaly not tied to a place.
    #[must_use]
    pub const fn new(kind: AnomalyKind) -> Self {
        Self {
            kind,
            offset: None,
            header: None,
        }
    }

    /// Sets the byte offset.
    #[must_use]
    pub const fn at(mut self, offset: u64) -> Self {
        self.offset = Some(offset);
        self
    }

    /// Sets the header index.
    #[must_use]
    pub const fn on_header(mut self, index: u32) -> Self {
        self.header = Some(index);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_through_json_and_text() {
        for &kind in AnomalyKind::ALL {
            let json = serde_json::to_value(kind).ok();
            assert_eq!(json, Some(serde_json::Value::from(kind.as_str())));
            assert_eq!(kind.as_str().parse::<AnomalyKind>().ok(), Some(kind));
        }
        assert!("nope".parse::<AnomalyKind>().is_err());
    }

    #[test]
    fn json_shape() {
        let a = Anomaly::new(AnomalyKind::BareLf).at(17).on_header(2);
        assert_eq!(
            serde_json::to_value(&a).ok(),
            Some(serde_json::json!({"kind": "bare_lf", "offset": 17, "header": 2}))
        );
    }
}
