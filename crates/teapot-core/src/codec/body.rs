//! Body readers for fixed length and until-close, and the chunked reader
//! behind the same interface.
//!
//! [`BodyReader`] continues after a head whose framing was decided
//! (`framing.rs`): fed bytes, it returns the decoded body bytes found in
//! them (chunk framing removed, content coding kept), how many input bytes
//! were the body's, and, once the body ends, an [`End`] or a
//! [`Malformed`]. It never holds body bytes itself: everything it returns
//! is a copy of part of the input just given, so memory is bounded by the
//! caller's read size plus the chunked decoder's bounded line buffers.
//!
//! The payload types of the body events ([`End`], [`Malformed`],
//! [`Interrupted`]) are defined here.
//!
//! Owner: bn-3gj.

use super::chunked::{ChunkError, ChunkedDecoder, Decoded, Trailers};
use super::framing::Framing;
use super::limits::Limits;
use crate::flow::{Anomaly, AnomalyKind};

/// A message ended normally.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct End {
    /// Decoded body bytes (the sum of the `BodyChunk`s).
    pub body_len: u64,
    /// Body bytes on the wire, chunk framing and trailers included.
    pub wire_len: u64,
    /// The trailer section, for a chunked body (possibly with no fields);
    /// `None` otherwise.
    pub trailers: Option<Trailers>,
    /// Oddities found in the body framing that did not stop it
    /// (`chunk_extension`). Offsets are from the start of the body.
    pub anomalies: Vec<Anomaly>,
}

/// Why a message is malformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum BodyError {
    /// The head's framing is ambiguous; no body was read.
    #[error("ambiguous framing: {0}")]
    AmbiguousFraming(AnomalyKind),
    /// The chunked framing is broken.
    #[error(transparent)]
    Chunk(#[from] ChunkError),
}

/// A message whose framing is broken or ambiguous.
///
/// Nothing after the point where it broke can be assigned to a message, so
/// the connection must be closed. The flow is kept with its bytes and marked
/// malformed (plan 6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Malformed {
    /// Why.
    pub error: BodyError,
    /// The anomaly to record. For a chunk error its offset is from the start
    /// of the body.
    pub anomaly: Anomaly,
    /// Decoded body bytes returned before it broke.
    pub body_len: u64,
    /// Body bytes taken on the wire before it broke.
    pub wire_len: u64,
}

/// The peer closed before the message ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Interrupted {
    /// Inside a head: these bytes were taken, and the head never ended.
    Head {
        /// The partial head, exactly as received.
        raw: Vec<u8>,
    },
    /// Inside a body.
    Body {
        /// Decoded body bytes returned before the close.
        body_len: u64,
        /// Body bytes taken on the wire before the close.
        wire_len: u64,
        /// The declared length, for a `Content-Length` body.
        expected: Option<u64>,
    },
}

/// How a body read ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The body is complete.
    End(Box<End>),
    /// The body is malformed.
    Malformed(Box<Malformed>),
}

/// The result of [`BodyReader::read`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "`consumed` says where the body stopped; the bytes after it are the next message"]
pub struct BodyRead {
    /// How many input bytes were the body's. Every byte, unless the body
    /// ended or broke.
    pub consumed: usize,
    /// Decoded body bytes found in them (may be empty).
    pub data: Vec<u8>,
    /// Set when the body ended or broke in these bytes.
    pub outcome: Option<Outcome>,
}

#[derive(Debug, Clone)]
enum Mode {
    Fixed { declared: u64, remaining: u64 },
    Chunked(Box<ChunkedDecoder>),
    UntilClose,
    Finished,
}

/// Sans-io body reader for one message.
#[derive(Debug, Clone)]
pub struct BodyReader {
    mode: Mode,
    body_len: u64,
    wire_len: u64,
}

impl BodyReader {
    /// A reader for the body `framing` describes; `None` for framings with
    /// no body to read (`Empty`, `Tunnel`, `Ambiguous`).
    #[must_use]
    pub fn for_framing(framing: &Framing, limits: Limits) -> Option<Self> {
        let mode = match framing {
            Framing::FixedLength(n) => Mode::Fixed {
                declared: *n,
                remaining: *n,
            },
            Framing::Chunked => Mode::Chunked(Box::new(ChunkedDecoder::new(limits))),
            Framing::UntilClose => Mode::UntilClose,
            Framing::Empty | Framing::Tunnel | Framing::Ambiguous(_) => return None,
        };
        Some(Self {
            mode,
            body_len: 0,
            wire_len: 0,
        })
    }

    /// True once the body ended or broke.
    #[must_use]
    pub const fn is_finished(&self) -> bool {
        matches!(self.mode, Mode::Finished)
    }

    /// Bytes held (only the chunked decoder's partial line or trailers).
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        match &self.mode {
            Mode::Chunked(decoder) => decoder.buffered_len(),
            _ => 0,
        }
    }

    /// Reads body bytes from `input`. Splitting the same bytes differently
    /// gives the same data (in different pieces) and the same outcome.
    pub fn read(&mut self, input: &[u8]) -> BodyRead {
        match &mut self.mode {
            Mode::Finished => BodyRead {
                consumed: 0,
                data: Vec::new(),
                outcome: None,
            },
            Mode::UntilClose => {
                self.body_len += input.len() as u64;
                self.wire_len += input.len() as u64;
                BodyRead {
                    consumed: input.len(),
                    data: input.to_vec(),
                    outcome: None,
                }
            }
            Mode::Fixed { remaining, .. } => {
                let n = usize::try_from(*remaining).map_or(input.len(), |r| r.min(input.len()));
                *remaining -= n as u64;
                let done = *remaining == 0;
                self.body_len += n as u64;
                self.wire_len += n as u64;
                let outcome = done.then(|| self.end(None, Vec::new()));
                BodyRead {
                    consumed: n,
                    data: input[..n].to_vec(),
                    outcome,
                }
            }
            Mode::Chunked(decoder) => {
                let mut data = Vec::new();
                let mut pos = 0;
                let outcome = loop {
                    let (used, step) = decoder.step(&input[pos..]);
                    let base = pos;
                    pos += used;
                    match step {
                        Decoded::Data(range) => {
                            data.extend_from_slice(&input[base + range.start..base + range.end]);
                        }
                        Decoded::NeedMore => break None,
                        Decoded::Done(trailers) => break Some(Ok(trailers)),
                        Decoded::Error(error, offset) => break Some(Err((error, offset))),
                    }
                };
                self.body_len = decoder.decoded_len();
                self.wire_len = decoder.wire_len();
                let anomalies = decoder.anomalies().to_vec();
                let outcome = outcome.map(|result| match result {
                    Ok(trailers) => self.end(Some(*trailers), anomalies),
                    Err((error, offset)) => self.malformed(error, offset),
                });
                BodyRead {
                    consumed: pos,
                    data,
                    outcome,
                }
            }
        }
    }

    /// The peer closed. An until-close body ends here; any other unfinished
    /// body was cut short.
    ///
    /// # Errors
    ///
    /// [`Interrupted::Body`] when the body had not ended.
    pub fn close(&mut self) -> Result<Option<End>, Interrupted> {
        let expected = match &self.mode {
            Mode::Finished => return Ok(None),
            Mode::UntilClose => {
                return Ok(self.end(None, Vec::new()).into_end());
            }
            Mode::Fixed { declared, .. } => Some(*declared),
            Mode::Chunked(_) => None,
        };
        self.mode = Mode::Finished;
        Err(Interrupted::Body {
            body_len: self.body_len,
            wire_len: self.wire_len,
            expected,
        })
    }

    fn end(&mut self, trailers: Option<Trailers>, anomalies: Vec<Anomaly>) -> Outcome {
        self.mode = Mode::Finished;
        Outcome::End(Box::new(End {
            body_len: self.body_len,
            wire_len: self.wire_len,
            trailers,
            anomalies,
        }))
    }

    fn malformed(&mut self, error: ChunkError, offset: u64) -> Outcome {
        self.mode = Mode::Finished;
        Outcome::Malformed(Box::new(Malformed {
            error: BodyError::Chunk(error),
            anomaly: Anomaly::new(error.anomaly_kind()).at(offset),
            body_len: self.body_len,
            wire_len: self.wire_len,
        }))
    }
}

impl Outcome {
    fn into_end(self) -> Option<End> {
        match self {
            Self::End(end) => Some(*end),
            Self::Malformed(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_all(reader: &mut BodyReader, input: &[u8]) -> (Vec<u8>, Option<Outcome>, usize) {
        let read = reader.read(input);
        (read.data, read.outcome, read.consumed)
    }

    #[test]
    fn fixed_length_stops_at_the_length() {
        let mut reader = BodyReader::for_framing(&Framing::FixedLength(3), Limits::default());
        let Some(reader) = reader.as_mut() else {
            panic!("no reader");
        };
        let (data, outcome, consumed) = read_all(reader, b"abcdef");
        assert_eq!((data.as_slice(), consumed), (&b"abc"[..], 3));
        assert!(
            matches!(outcome, Some(Outcome::End(end)) if end.body_len == 3 && end.trailers.is_none())
        );
        assert!(reader.is_finished());
    }

    #[test]
    fn fixed_length_cut_short_is_interrupted() {
        let Some(mut reader) = BodyReader::for_framing(&Framing::FixedLength(5), Limits::default())
        else {
            panic!("no reader");
        };
        let read = reader.read(b"ab");
        assert_eq!((read.consumed, read.outcome), (2, None));
        assert_eq!(
            reader.close(),
            Err(Interrupted::Body {
                body_len: 2,
                wire_len: 2,
                expected: Some(5)
            })
        );
    }

    #[test]
    fn until_close_ends_at_close() {
        let Some(mut reader) = BodyReader::for_framing(&Framing::UntilClose, Limits::default())
        else {
            panic!("no reader");
        };
        let read = reader.read(b"all of it");
        assert_eq!(read.data, b"all of it");
        let end = reader.close().ok().flatten();
        assert_eq!(end.map(|e| (e.body_len, e.wire_len)), Some((9, 9)));
    }

    #[test]
    fn no_reader_for_bodiless_framings() {
        for framing in [
            Framing::Empty,
            Framing::Tunnel,
            Framing::Ambiguous(Anomaly::new(AnomalyKind::InvalidContentLength)),
        ] {
            assert!(BodyReader::for_framing(&framing, Limits::default()).is_none());
        }
    }
}
