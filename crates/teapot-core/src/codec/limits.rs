//! Configurable limits: 64 KB of headers, 256 header lines, a start-line
//! length, and (bn-3gj) bounded read-ahead for pipelining and a chunk
//! extension length.
//!
//! A head over a limit is an error event, never a panic or an unbounded buffer:
//! the head parser stops buffering at the limit and reports what it captured
//! (`codec::event::Event::HeadOverLimit`).
//!
//! Owner: bn-136. bn-3gj adds the read-ahead limit.

use crate::flow::AnomalyKind;

/// Default for [`Limits::max_head_bytes`]: 64 KiB (plan 6.2).
pub const DEFAULT_MAX_HEAD_BYTES: usize = 64 * 1024;

/// Default for [`Limits::max_header_lines`]: 256 (plan 6.2).
pub const DEFAULT_MAX_HEADER_LINES: usize = 256;

/// Default for [`Limits::max_start_line_bytes`]: 16 KiB. The plan sets no
/// figure; this is twice the common 8 KiB server default, so long test URLs
/// still fit.
pub const DEFAULT_MAX_START_LINE_BYTES: usize = 16 * 1024;

/// Default for [`Limits::max_read_ahead`]: 64 KiB, room for one more full
/// head (a pipelined request) or a large TLS `ClientHello` after a `CONNECT`.
pub const DEFAULT_MAX_READ_AHEAD: usize = 64 * 1024;

/// Default for [`Limits::max_chunk_extension_bytes`]: 4 KiB per chunk-size
/// line. Real senders use none; the limit only bounds the line buffer.
pub const DEFAULT_MAX_CHUNK_EXTENSION_BYTES: usize = 4 * 1024;

/// Limits on what one message may make the codec buffer.
///
/// Construct with [`Limits::default`] and change fields; the struct is
/// `#[non_exhaustive]` because bn-3gj adds the read-ahead limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// Most bytes a head may have: leading empty lines, start line, header
    /// lines and the final empty line, line endings included.
    pub max_head_bytes: usize,
    /// Most header lines after the start line, folded continuation lines
    /// included, the final empty line not.
    pub max_header_lines: usize,
    /// Most bytes the start line may have, its line ending included.
    pub max_start_line_bytes: usize,
    /// Most bytes the message reader holds past the end of a message while
    /// it waits for the caller to start the next one (pipelined requests,
    /// tunnel bytes after a `CONNECT`). Bytes over it stay with the caller,
    /// which should stop reading the socket until they fit (bn-3gj).
    pub max_read_ahead: usize,
    /// Most bytes of chunk extensions (everything after the chunk size, up
    /// to the CRLF) on one chunk-size line. Over it the body is malformed
    /// (bn-3gj). Trailers are bounded by the head limits above.
    pub max_chunk_extension_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_head_bytes: DEFAULT_MAX_HEAD_BYTES,
            max_header_lines: DEFAULT_MAX_HEADER_LINES,
            max_start_line_bytes: DEFAULT_MAX_START_LINE_BYTES,
            max_read_ahead: DEFAULT_MAX_READ_AHEAD,
            max_chunk_extension_bytes: DEFAULT_MAX_CHUNK_EXTENSION_BYTES,
        }
    }
}

impl Limits {
    /// These limits with `max_head_bytes` replaced.
    #[must_use]
    pub const fn with_max_head_bytes(mut self, value: usize) -> Self {
        self.max_head_bytes = value;
        self
    }

    /// These limits with `max_header_lines` replaced.
    #[must_use]
    pub const fn with_max_header_lines(mut self, value: usize) -> Self {
        self.max_header_lines = value;
        self
    }

    /// These limits with `max_start_line_bytes` replaced.
    #[must_use]
    pub const fn with_max_start_line_bytes(mut self, value: usize) -> Self {
        self.max_start_line_bytes = value;
        self
    }

    /// These limits with `max_read_ahead` replaced.
    #[must_use]
    pub const fn with_max_read_ahead(mut self, value: usize) -> Self {
        self.max_read_ahead = value;
        self
    }

    /// These limits with `max_chunk_extension_bytes` replaced.
    #[must_use]
    pub const fn with_max_chunk_extension_bytes(mut self, value: usize) -> Self {
        self.max_chunk_extension_bytes = value;
        self
    }
}

/// Which limit a head went over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum LimitExceeded {
    /// The head was longer than [`Limits::max_head_bytes`].
    #[error("head longer than {limit} bytes")]
    HeadBytes {
        /// The configured limit.
        limit: usize,
    },
    /// The head had more than [`Limits::max_header_lines`] header lines.
    #[error("head has more than {limit} header lines")]
    HeaderLines {
        /// The configured limit.
        limit: usize,
    },
    /// The start line was longer than [`Limits::max_start_line_bytes`].
    #[error("start line longer than {limit} bytes")]
    StartLineBytes {
        /// The configured limit.
        limit: usize,
    },
}

impl LimitExceeded {
    /// The anomaly recorded on the flow for this limit.
    #[must_use]
    pub const fn anomaly_kind(self) -> AnomalyKind {
        match self {
            Self::HeadBytes { .. } => AnomalyKind::HeadTooLarge,
            Self::HeaderLines { .. } => AnomalyKind::TooManyHeaders,
            Self::StartLineBytes { .. } => AnomalyKind::StartLineTooLong,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_the_plan_figures() {
        let limits = Limits::default();
        assert_eq!(limits.max_head_bytes, 65_536);
        assert_eq!(limits.max_header_lines, 256);
        assert_eq!(limits.max_start_line_bytes, 16_384);
        assert_eq!(limits.max_read_ahead, 65_536);
        assert_eq!(limits.max_chunk_extension_bytes, 4_096);
        let small = limits.with_max_head_bytes(10).with_max_header_lines(2);
        assert_eq!((small.max_head_bytes, small.max_header_lines), (10, 2));
    }

    #[test]
    fn every_limit_breaks_framing() {
        for limit in [
            LimitExceeded::HeadBytes { limit: 1 },
            LimitExceeded::HeaderLines { limit: 1 },
            LimitExceeded::StartLineBytes { limit: 1 },
        ] {
            assert!(limit.anomaly_kind().breaks_framing(), "{limit}");
        }
    }
}
