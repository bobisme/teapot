//! `permessage-deflate` (RFC 7692) as the relay needs it (bn-3s5la).
//!
//! - [`forwardable`] and [`negotiate`]: which offer goes upstream unchanged,
//!   and what the server's answer means. An answer the client's offer does
//!   not allow is [`Answer::Invalid`]: teapot then reads no data message of
//!   the connection.
//! - [`Inflater`]: one per direction, reads a copy of what is relayed. It
//!   works in steps of at most [`STEP`] bytes of output, so the relay can
//!   give the runtime back between them, and stops a message at
//!   [`MAX_INFLATED`], a bound on the work: what is over the capture cap is
//!   counted, not kept.
//! - [`Deflater`]: compresses what teapot itself puts in a message's place.
//!
//! A direction with context takeover (the default) is one long stream: once
//! a message could not be read, no later one can ([`Unreadable`]). Without
//! it, each message stands alone and reading resumes at the next one.

use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use teapot_core::flow::Headers;

/// Most output of one inflate step.
pub const STEP: usize = 64 * 1024;
/// Most bytes inflated of one message; past it the message is unreadable.
pub const MAX_INFLATED: u64 = 64 * 1024 * 1024;
/// What a sender cuts off the end of each message (RFC 7692 section 7.2.1).
pub const TAIL: [u8; 4] = [0, 0, 0xff, 0xff];
/// The largest window, and the only one this build can compress for.
const FULL_WINDOW: u8 = 15;

/// Why a data message could not be read. `code` is part of the flow's tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Unreadable {
    /// The server's answer names an extension the offer does not allow.
    #[error("the server's Sec-WebSocket-Extensions answer does not fit the offer")]
    InvalidAnswer,
    /// The message inflates to more than [`MAX_INFLATED`].
    #[error("the message inflates to more than the limit")]
    TooLarge,
    /// The bytes are not valid DEFLATE data.
    #[error("the compressed bytes are not valid")]
    Corrupt,
    /// A final DEFLATE block, after which the stream's window is not
    /// followed.
    #[error("the compressed stream has a final block")]
    FinalBlock,
}

impl Unreadable {
    /// Short kebab-case name for tags and logs.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidAnswer => "invalid-answer",
            Self::TooLarge => "too-large",
            Self::Corrupt => "corrupt",
            Self::FinalBlock => "final-block",
        }
    }
}

/// How one direction is compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Direction {
    /// A message may refer back to the ones before it.
    pub takeover: bool,
    /// The sender's window, 8 to 15 bits.
    pub window_bits: u8,
}

/// The negotiated extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    /// Client to server.
    pub client: Direction,
    /// Server to client.
    pub server: Direction,
}

/// What the server answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// No extension.
    None,
    /// `permessage-deflate` with these parameters.
    Deflate(Params),
    /// Anything the offer does not allow.
    Invalid,
}

/// What an element says of the client's window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum ClientBits {
    /// Nothing.
    #[default]
    Absent,
    /// `client_max_window_bits` alone: the client can take a limit.
    Any,
    /// With a value.
    Most(u8),
}

/// One `permessage-deflate` element of a header.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Element {
    server_no_takeover: bool,
    client_no_takeover: bool,
    server_bits: Option<u8>,
    client_bits: ClientBits,
}

/// True when the offer in `headers` can go upstream as it is: it names only
/// `permessage-deflate`, with valid parameters.
#[must_use]
pub fn forwardable(headers: &Headers) -> bool {
    elements(headers).is_some_and(|offers| !offers.is_empty())
}

/// What the server's answer in `response` means for the offer that went out
/// in `request`.
#[must_use]
pub fn negotiate(request: &Headers, response: &Headers) -> Answer {
    if !response.contains(b"sec-websocket-extensions") {
        return Answer::None;
    }
    let (Some(offers), Some(answer)) = (elements(request), elements(response)) else {
        return Answer::Invalid;
    };
    let [answer] = answer[..] else {
        return Answer::Invalid;
    };
    // An answer always gives the client's window a value.
    if answer.client_bits == ClientBits::Any || !offers.iter().any(|offer| offer.allows(answer)) {
        return Answer::Invalid;
    }
    Answer::Deflate(Params {
        client: Direction {
            takeover: !answer.client_no_takeover,
            window_bits: match answer.client_bits {
                ClientBits::Most(bits) => bits,
                _ => FULL_WINDOW,
            },
        },
        server: Direction {
            takeover: !answer.server_no_takeover,
            window_bits: answer.server_bits.unwrap_or(FULL_WINDOW),
        },
    })
}

impl Element {
    /// RFC 7692 section 7.1: what a server may answer to this offer.
    fn allows(self, answer: Self) -> bool {
        let server_bits = self
            .server_bits
            .is_none_or(|most| answer.server_bits.is_some_and(|bits| bits <= most));
        let client_bits = match (self.client_bits, answer.client_bits) {
            (_, ClientBits::Absent) => true,
            (ClientBits::Absent, _) => false,
            (ClientBits::Most(most), ClientBits::Most(bits)) => bits <= most,
            _ => true,
        };
        (!self.server_no_takeover || answer.server_no_takeover) && server_bits && client_bits
    }

    fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split(';').map(str::trim);
        if !parts.next()?.eq_ignore_ascii_case("permessage-deflate") {
            return None;
        }
        let mut out = Self::default();
        for part in parts {
            let (name, value) = match part.split_once('=') {
                Some((name, value)) => (name.trim(), Some(window_bits(value.trim())?)),
                None => (part, None),
            };
            // A repeated parameter is invalid, and so is an unknown one.
            let fresh = match (name.to_ascii_lowercase().as_str(), value) {
                ("server_no_context_takeover", None) => {
                    !std::mem::replace(&mut out.server_no_takeover, true)
                }
                ("client_no_context_takeover", None) => {
                    !std::mem::replace(&mut out.client_no_takeover, true)
                }
                ("server_max_window_bits", Some(bits)) => out.server_bits.replace(bits).is_none(),
                ("client_max_window_bits", bits) => {
                    let said = bits.map_or(ClientBits::Any, ClientBits::Most);
                    std::mem::replace(&mut out.client_bits, said) == ClientBits::Absent
                }
                _ => false,
            };
            if !fresh {
                return None;
            }
        }
        Some(out)
    }
}

/// Every element of the extension headers; `None` when one is not a valid
/// `permessage-deflate`.
fn elements(headers: &Headers) -> Option<Vec<Element>> {
    let mut out = Vec::new();
    for value in headers.get_all(b"sec-websocket-extensions") {
        for element in std::str::from_utf8(value).ok()?.split(',') {
            out.push(Element::parse(element.trim())?);
        }
    }
    Some(out)
}

/// 8 to 15, without leading zeros, as a token or a quoted string.
fn window_bits(text: &str) -> Option<u8> {
    let text = text
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(text);
    (8..=FULL_WINDOW).find(|bits| bits.to_string() == text)
}

/// Reads one direction's compressed messages.
pub struct Inflater {
    stream: Decompress,
    takeover: bool,
    buf: Vec<u8>,
    /// Bytes inflated of the message so far.
    total: u64,
    /// The message had a final block: nothing may come after it.
    ended: bool,
}

impl std::fmt::Debug for Inflater {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inflater")
            .field("takeover", &self.takeover)
            .field("total", &self.total)
            .finish_non_exhaustive()
    }
}

impl Inflater {
    /// For a direction compressed as `how`.
    #[must_use]
    pub fn new(how: Direction) -> Self {
        Self {
            // The largest window reads a stream of any smaller one.
            stream: Decompress::new(false),
            takeover: how.takeover,
            buf: Vec::new(),
            total: 0,
            ended: false,
        }
    }

    /// True when an unreadable message makes every later one unreadable.
    #[must_use]
    pub const fn takeover(&self) -> bool {
        self.takeover
    }

    /// A compressed message begins.
    pub fn begin(&mut self) {
        self.total = 0;
        self.ended = false;
        if !self.takeover {
            self.stream.reset(false);
        }
    }

    /// One step: how much of `input` it used, and what came out (at most
    /// [`STEP`] bytes). A full output means there may be more without any
    /// further input.
    ///
    /// # Errors
    ///
    /// Why the message cannot be read any further.
    pub fn step(&mut self, input: &[u8]) -> Result<(usize, &[u8]), Unreadable> {
        self.buf.resize(STEP, 0);
        let (used, made) = (self.stream.total_in(), self.stream.total_out());
        let status = self
            .stream
            .decompress(input, &mut self.buf, FlushDecompress::None)
            .map_err(|_| Unreadable::Corrupt)?;
        let count = |now: u64, before: u64| usize::try_from(now - before).unwrap_or(usize::MAX);
        let used = count(self.stream.total_in(), used);
        let made = count(self.stream.total_out(), made);
        if status == Status::StreamEnd {
            // Only what ends a message can follow: an empty stored block.
            if self.takeover {
                return Err(Unreadable::FinalBlock);
            }
            self.stream.reset(false);
        }
        if self.ended && made > 0 {
            return Err(Unreadable::FinalBlock);
        }
        self.ended |= status == Status::StreamEnd;
        if used == 0 && made == 0 && !input.is_empty() {
            return Err(Unreadable::Corrupt);
        }
        self.total += made as u64;
        if self.total > MAX_INFLATED {
            return Err(Unreadable::TooLarge);
        }
        Ok((used, &self.buf[..made]))
    }
}

/// Compresses the messages teapot writes on one direction, after which the
/// receiver's window holds only what went through here.
pub struct Deflater {
    stream: Compress,
    takeover: bool,
}

impl std::fmt::Debug for Deflater {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Deflater")
            .field("takeover", &self.takeover)
            .finish_non_exhaustive()
    }
}

impl Deflater {
    /// `None` when the negotiated window is smaller than this build can
    /// compress for: messages then go uncompressed, which is always valid.
    #[must_use]
    pub fn new(how: Direction) -> Option<Self> {
        (how.window_bits == FULL_WINDOW).then(|| Self {
            stream: Compress::new(Compression::default(), false),
            takeover: how.takeover,
        })
    }

    /// `payload` as one message, without its [`TAIL`]. Gives the runtime
    /// back after each piece of it. `None`: compression failed, and this
    /// compressor must not be used again.
    pub async fn message(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
        if !self.takeover {
            self.stream.reset();
        }
        let mut out = Vec::new();
        for piece in payload.chunks(STEP) {
            self.push(piece, FlushCompress::None, &mut out)?;
            asupersync::runtime::yield_now().await;
        }
        self.push(&[], FlushCompress::Sync, &mut out)?;
        out.ends_with(&TAIL).then(|| {
            out.truncate(out.len() - TAIL.len());
            out
        })
    }

    fn push(&mut self, mut input: &[u8], flush: FlushCompress, out: &mut Vec<u8>) -> Option<()> {
        loop {
            out.reserve(STEP);
            let (used, room) = (self.stream.total_in(), out.capacity() - out.len());
            let made = self.stream.total_out();
            self.stream.compress_vec(input, out, flush).ok()?;
            let used = usize::try_from(self.stream.total_in() - used).ok()?;
            let made = usize::try_from(self.stream.total_out() - made).ok()?;
            input = &input[used..];
            // Room left over: nothing more is waiting to come out.
            if input.is_empty() && made < room {
                return Some(());
            }
            if used == 0 && made == 0 {
                return None;
            }
        }
    }
}

#[cfg(test)]
mod tests;
