//! Exact, bounded HTTP/2 framing.
//!
//! [`FrameReader`] gives [`asupersync::http::h2::FrameCodec`] exactly one
//! complete wire frame at a time. That is important for unknown extension
//! frames: the public codec intentionally skips them, so decoding a shared
//! coalesced buffer could otherwise pair one frame's raw bytes with the next
//! frame's semantic value. The caller records the returned [`RawFrame`]
//! before advancing the connection state machine.
//!
//! A terminal error owns every byte already read but not emitted. This makes a
//! malformed frame and any coalesced tail available as evidence. Reads are
//! capped before they happen, and the nine-byte header is read separately, so
//! an oversized declaration is refused without allocating its payload.

use std::fmt;
use std::io;

use asupersync::bytes::{Bytes, BytesMut};
use asupersync::codec::Decoder;
use asupersync::http::h2::{ErrorCode, Frame, FrameCodec, H2Error};
use asupersync::io::AsyncRead;

use crate::stream::read_some;

/// HTTP/2's fixed frame header length.
pub const FRAME_HEADER_LEN: usize = 9;
/// Absolute cap on one peer-controlled frame payload.
pub const MAX_FRAME_PAYLOAD: usize = 256 * 1024;
/// Absolute cap on bytes retained while one frame is incomplete.
pub const MAX_PARTIAL_FRAME: usize = MAX_FRAME_PAYLOAD + FRAME_HEADER_LEN;
/// Reusable transport-read scratch allocated once per [`FrameReader::read_from`].
pub const READ_SCRATCH_LEN: usize = 16 * 1024;

/// Which side of the connection produced exact wire bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Direction {
    /// Bytes received from the peer.
    Received,
    /// Bytes written to the peer.
    Sent,
}

/// One exact HTTP/2 wire frame.
#[derive(Clone, PartialEq, Eq)]
pub struct RawFrame {
    direction: Direction,
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload_len: usize,
    bytes: Bytes,
}

impl fmt::Debug for RawFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawFrame")
            .field("direction", &self.direction)
            .field("frame_type", &format_args!("0x{:02x}", self.frame_type))
            .field("flags", &format_args!("0x{:02x}", self.flags))
            .field("stream_id", &self.stream_id)
            .field("payload_len", &self.payload_len)
            .finish_non_exhaustive()
    }
}

impl RawFrame {
    /// Parse metadata from a complete frame. The caller has already checked
    /// that `bytes` contains at least the fixed header.
    #[must_use]
    pub fn from_bytes(direction: Direction, bytes: Bytes) -> Self {
        debug_assert!(bytes.len() >= FRAME_HEADER_LEN);
        let payload_len = payload_len(&bytes);
        let stream_id = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) & 0x7fff_ffff;
        Self {
            direction,
            frame_type: bytes[3],
            flags: bytes[4],
            stream_id,
            payload_len,
            bytes,
        }
    }

    /// Where the bytes travelled.
    #[must_use]
    pub const fn direction(&self) -> Direction {
        self.direction
    }

    /// Numeric HTTP/2 frame type.
    #[must_use]
    pub const fn frame_type(&self) -> u8 {
        self.frame_type
    }

    /// Wire flags byte.
    #[must_use]
    pub const fn flags(&self) -> u8 {
        self.flags
    }

    /// Reserved-bit-stripped stream identifier.
    #[must_use]
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }

    /// Declared payload length.
    #[must_use]
    pub const fn payload_len(&self) -> usize {
        self.payload_len
    }

    /// Header and payload exactly as they appeared on the wire.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Exact payload bytes, including padding and priority fields.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.bytes[FRAME_HEADER_LEN..]
    }

    /// Whether this frame ends a HEADERS/CONTINUATION block.
    #[must_use]
    pub const fn ends_header_block(&self) -> bool {
        self.flags & 0x4 != 0
    }
}

/// Why an incomplete or rejected frame ended the connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadFailure {
    /// The transport failed.
    Io(io::ErrorKind),
    /// The peer ended the transport in the middle of a frame.
    Truncated,
    /// The frame declaration exceeded the configured input cap.
    Oversized {
        /// Declared payload bytes.
        declared: usize,
        /// Accepted payload bytes.
        limit: usize,
    },
    /// The complete frame did not decode.
    Decode,
    /// The caller supplied more prefetched bytes than the bounded buffer can
    /// retain. This is kept separate from a wire declaration for diagnostics.
    BufferFull,
}

/// A rejected or truncated frame together with all un-emitted received bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameReadError {
    /// The protocol code to put in GOAWAY.
    pub code: ErrorCode,
    /// Exact bytes read but not emitted as a [`RawFrame`].
    pub bytes: Bytes,
    /// Stable failure class.
    pub failure: ReadFailure,
    /// Human-readable detail for the flow and GOAWAY debug data.
    pub reason: String,
}

impl fmt::Display for FrameReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "HTTP/2 frame read failed after {} captured bytes ({}); {}",
            self.bytes.len(),
            self.code,
            self.reason
        )
    }
}

impl std::error::Error for FrameReadError {}

/// A decoded frame paired with its exact received bytes.
#[derive(Debug)]
pub struct DecodedFrame {
    /// Exact bytes and frame metadata.
    pub raw: RawFrame,
    /// Semantic frame for `Connection::process_frame`.
    pub frame: Frame,
}

/// Result of asking the sans-I/O reader for one frame.
#[derive(Debug)]
pub enum DecodeStatus {
    /// One complete frame.
    Frame(DecodedFrame),
    /// More bytes are required; the requested count never exceeds the cap.
    NeedMore(usize),
}

/// Cumulative bounded work performed while reading exact wire frames.
///
/// These counters make short-read amplification observable without relying on
/// allocator-global instrumentation. Scratch allocations grow with frame-read
/// operations, never with the number of partial transport reads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FrameReadWork {
    /// Calls made to the supplied stream while a frame needed more bytes.
    pub read_calls: u64,
    /// Fixed scratch buffers allocated by [`FrameReader::read_from`].
    pub scratch_allocations: u64,
    /// Bytes zeroed when those fixed scratch buffers were allocated.
    pub scratch_zeroed_bytes: u64,
}

/// Bounded, one-wire-frame-at-a-time decoder.
#[derive(Debug)]
pub struct FrameReader {
    buffer: BytesMut,
    codec: FrameCodec,
    frame_payload_limit: usize,
    buffer_limit: usize,
    work: FrameReadWork,
}

impl FrameReader {
    /// A reader whose peer frame payloads are limited to `max_frame_size`,
    /// capped by [`MAX_FRAME_PAYLOAD`].
    #[must_use]
    pub fn new(max_frame_size: u32) -> Self {
        let frame_payload_limit = usize::try_from(max_frame_size)
            .unwrap_or(MAX_FRAME_PAYLOAD)
            .min(MAX_FRAME_PAYLOAD);
        let mut codec = FrameCodec::new();
        codec.set_max_frame_size(u32::try_from(frame_payload_limit).unwrap_or(256 * 1024));
        Self {
            buffer: BytesMut::new(),
            codec,
            frame_payload_limit,
            buffer_limit: frame_payload_limit + FRAME_HEADER_LEN,
            work: FrameReadWork::default(),
        }
    }

    /// Maximum retained bytes for an incomplete frame.
    #[must_use]
    pub const fn buffer_limit(&self) -> usize {
        self.buffer_limit
    }

    /// Bytes currently retained for the next frame.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }

    /// Cumulative transport-read and scratch-allocation work.
    #[must_use]
    pub const fn work(&self) -> FrameReadWork {
        self.work
    }

    /// Add caller-owned prefetched bytes without exceeding the input cap.
    ///
    /// # Errors
    ///
    /// Returns [`ReadFailure::BufferFull`] and retains exactly the admitted
    /// prefix when the input cannot fit. A transport driver normally uses
    /// [`Self::read_from`], which never asks the stream for too much.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), FrameReadError> {
        let room = self.buffer_limit.saturating_sub(self.buffer.len());
        let admitted = room.min(bytes.len());
        self.buffer.extend_from_slice(&bytes[..admitted]);
        if admitted == bytes.len() {
            return Ok(());
        }
        Err(self.fail(
            ErrorCode::FrameSizeError,
            ReadFailure::BufferFull,
            format!(
                "partial frame reached {}-byte buffer cap with {} more bytes supplied",
                self.buffer_limit,
                bytes.len() - admitted
            ),
        ))
    }

    /// Decode one frame from already buffered input.
    ///
    /// # Errors
    ///
    /// A declaration above the cap or a malformed complete frame. The error
    /// drains all buffered bytes so malformed input and a coalesced tail stay
    /// together as terminal evidence.
    pub fn decode(&mut self) -> Result<DecodeStatus, FrameReadError> {
        if self.buffer.len() < FRAME_HEADER_LEN {
            return Ok(DecodeStatus::NeedMore(FRAME_HEADER_LEN - self.buffer.len()));
        }
        let declared = payload_len(&self.buffer);
        if declared > self.frame_payload_limit {
            return Err(self.fail(
                ErrorCode::FrameSizeError,
                ReadFailure::Oversized {
                    declared,
                    limit: self.frame_payload_limit,
                },
                format!(
                    "declared frame payload {declared} exceeds {}",
                    self.frame_payload_limit
                ),
            ));
        }
        let frame_len = FRAME_HEADER_LEN + declared;
        if self.buffer.len() < frame_len {
            return Ok(DecodeStatus::NeedMore(frame_len - self.buffer.len()));
        }

        let mut encoded = self.buffer.split_to(frame_len);
        let bytes = encoded.clone().freeze();
        match self.codec.decode(&mut encoded) {
            Ok(Some(frame)) if encoded.is_empty() => Ok(DecodeStatus::Frame(DecodedFrame {
                raw: RawFrame::from_bytes(Direction::Received, bytes),
                frame,
            })),
            Ok(None) if encoded.is_empty() => {
                let raw = RawFrame::from_bytes(Direction::Received, bytes);
                let frame = Frame::Unknown {
                    frame_type: raw.frame_type(),
                    stream_id: raw.stream_id(),
                    payload: Bytes::copy_from_slice(raw.payload()),
                };
                Ok(DecodeStatus::Frame(DecodedFrame { raw, frame }))
            }
            Ok(_) => {
                self.prepend(&bytes);
                Err(self.fail(
                    ErrorCode::ProtocolError,
                    ReadFailure::Decode,
                    "complete frame was not fully consumed".to_owned(),
                ))
            }
            Err(error) => {
                self.prepend(&bytes);
                Err(self.decode_error(error))
            }
        }
    }

    /// Read and decode one exact frame. `None` is a clean EOF at a frame
    /// boundary.
    ///
    /// # Errors
    ///
    /// Transport, truncation, size and frame-decode failures. A cancelled
    /// operation remains `io::ErrorKind::Interrupted` for the driver to
    /// classify as cancellation rather than retrying.
    pub async fn read_from<S: AsyncRead + Unpin>(
        &mut self,
        stream: &mut S,
    ) -> Result<Option<DecodedFrame>, FrameReadError> {
        let mut need = match self.decode()? {
            DecodeStatus::Frame(frame) => return Ok(Some(frame)),
            DecodeStatus::NeedMore(need) => need,
        };
        // Keep the fixed scratch off the async state machine's stack and
        // allocate it once for this operation, not once per partial read.
        // Drivers commonly hold one read future per connection.
        let mut chunk = vec![0_u8; READ_SCRATCH_LEN].into_boxed_slice();
        self.work.scratch_allocations = self.work.scratch_allocations.saturating_add(1);
        self.work.scratch_zeroed_bytes = self
            .work
            .scratch_zeroed_bytes
            .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        loop {
            let room = self.buffer_limit.saturating_sub(self.buffer.len());
            if room == 0 {
                return Err(self.fail(
                    ErrorCode::FrameSizeError,
                    ReadFailure::BufferFull,
                    format!(
                        "partial frame reached {}-byte buffer cap",
                        self.buffer_limit
                    ),
                ));
            }
            // Ask for exactly the missing bytes. Besides bounding memory, this
            // leaves a coalesced next frame in the transport rather than
            // accidentally attributing it to the current frame.
            let read_len = need.min(room).min(chunk.len());
            self.work.read_calls = self.work.read_calls.saturating_add(1);
            match read_some(stream, &mut chunk[..read_len]).await {
                Ok(0) if self.buffer.is_empty() => return Ok(None),
                Ok(0) => {
                    return Err(self.fail(
                        ErrorCode::ProtocolError,
                        ReadFailure::Truncated,
                        "EOF in HTTP/2 frame".to_owned(),
                    ));
                }
                Ok(n) => self.buffer.extend_from_slice(&chunk[..n]),
                Err(error) => {
                    let kind = error.kind();
                    return Err(self.fail(
                        ErrorCode::InternalError,
                        ReadFailure::Io(kind),
                        error.to_string(),
                    ));
                }
            }
            need = match self.decode()? {
                DecodeStatus::Frame(frame) => return Ok(Some(frame)),
                DecodeStatus::NeedMore(need) => need,
            };
        }
    }

    fn decode_error(&mut self, error: H2Error) -> FrameReadError {
        self.fail(error.code, ReadFailure::Decode, error.message)
    }

    fn prepend(&mut self, first: &[u8]) {
        let mut all = BytesMut::with_capacity(first.len() + self.buffer.len());
        all.extend_from_slice(first);
        all.extend_from_slice(&self.buffer);
        self.buffer = all;
    }

    fn fail(&mut self, code: ErrorCode, failure: ReadFailure, reason: String) -> FrameReadError {
        FrameReadError {
            code,
            bytes: std::mem::take(&mut self.buffer).freeze(),
            failure,
            reason,
        }
    }
}

/// Encode one frame and retain the exact bytes that the sole writer will send.
///
/// # Errors
///
/// The frame is internally invalid or exceeds HTTP/2's encoding bounds.
pub fn encode(frame: &Frame) -> Result<RawFrame, H2Error> {
    let mut bytes = BytesMut::new();
    frame.encode(&mut bytes)?;
    Ok(RawFrame::from_bytes(Direction::Sent, bytes.freeze()))
}

fn payload_len(bytes: &[u8]) -> usize {
    (usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2])
}
