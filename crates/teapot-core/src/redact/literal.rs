//! Literal secrets masked where stored data is written (layout rule 6).
//!
//! The rest of [`super`] masks by name and format, and only in a copy made
//! for export: the stored flow keeps what was on the wire. A few values must
//! never reach storage at all, because the engine itself made them and they
//! are bearer secrets: the path secret of `teapot proxy setup`
//! (`teapot_engine::setup_listener`) is one. A client that already uses the
//! proxy and opens the setup URL sends it through the proxy, which captures
//! and refuses the request, so the secret would be stored in the refused
//! flow and logged in the trace line of its target.
//!
//! So the engine [`register`]s such a value before it can be used, and every
//! writer of stored data masks it ([`mask`], [`mask_string`]):
//!
//! - the flow store's writer thread, for every record it applies (flows,
//!   refused ones included, messages, bodies, WebSocket messages, notes and
//!   the audit rows; `teapot_store::writer`), a body that arrives in
//!   chunks as one [`Stream`], and the audit insert of the commands that run
//!   without an engine (`teapot_store::audit::insert`);
//! - the log writers, for every finished line of the log file and of
//!   standard error (`teapot_engine::obs::mask::sanitize_line`);
//! - a detached engine's standard output and error, line by line, before
//!   the text leaves its process for the one that started it
//!   (`teapot_engine::obs::stderr_mask`, bn-4u95v): the list is this
//!   process's, so the reader of that text cannot mask for it.
//!
//! # One process-wide list
//!
//! The list is one per process, not one per engine: every writer reaches it
//! without being handed it, so no writer can be made without it. Masking a
//! value another engine of the same process registered costs nothing: each
//! is at least [`MIN_LEN`] random characters and never occurs by chance.
//!
//! A value stays registered for the life of the process. A record queued
//! while its session was open can reach the writer after the session closed,
//! and nothing marks the moment no such record is left; so there is no safe
//! time to forget a value, and none is forgotten. The list is capped at
//! [`MAX_LITERALS`]; [`register`] refuses one more, and the caller opens
//! nothing then.
//!
//! # The mask
//!
//! A match is overwritten in place by `[REDACTED---]` of the same length
//! ([`fill`]): lengths, offsets and `Content-Length` stay true, and the bytes
//! stay valid UTF-8 and need no escaping in JSON. Values are printable ASCII
//! with no quote or backslash, so a match is the same bytes wherever it is
//! written. Values are masked longest first: a value that holds another
//! registered one (a token, and its claims registered on their own) is
//! masked whole, never cut by the shorter one into pieces that no longer
//! match it (bn-1hvi review cr-1z5my4).
//!
//! # Bodies in chunks
//!
//! A body written in pieces is masked as the one byte stream it becomes, by
//! a [`Stream`]: each chunk is joined to the tail held back from the ones
//! before, the whole is masked, and only what could still become a value
//! is held back again: the longest suffix that is a proper prefix of some
//! registered value. A match that crosses a join begins with such a
//! suffix, so it lies wholly in bytes not yet written and is masked in
//! place before any of it is. Anything else, such as a small server-sent
//! event, is released at once: a live body stays readable as it arrives.
//! [`Stream::finish`] gives the held tail at the end of the body. A writer
//! of such a body gives out only what [`Stream::push`] returns, so what it
//! has written lags the chunks only by a tail that really begins a value,
//! and [`Stream::held`] says how long that is.
//!
//! Owner: bn-1wcr.

use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{PoisonError, RwLock};

use memchr::memmem;

/// The shortest value accepted.
pub const MIN_LEN: usize = 16;
/// The longest value accepted.
pub const MAX_LEN: usize = 256;
/// The most values one process registers.
pub const MAX_LITERALS: usize = 4096;

static LITERALS: RwLock<Vec<Box<[u8]>>> = RwLock::new(Vec::new());
static ANY: AtomicBool = AtomicBool::new(false);

/// Why a value was not registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LiteralError {
    /// Shorter than [`MIN_LEN`], longer than [`MAX_LEN`], or not printable
    /// ASCII without a quote or a backslash.
    #[error(
        "a literal secret is {MIN_LEN} to {MAX_LEN} printable ASCII characters with no quote or backslash"
    )]
    Shape,
    /// [`MAX_LITERALS`] are registered already.
    #[error("{MAX_LITERALS} literal secrets are registered already")]
    Full,
}

/// Registers `value`: from now on every writer of stored data masks it.
/// Registering a value twice keeps one copy.
///
/// # Errors
///
/// [`LiteralError`]: the value has the wrong shape, or the list is full.
pub fn register(value: &[u8]) -> Result<(), LiteralError> {
    let printable = value
        .iter()
        .all(|b| matches!(b, 0x21..=0x7e) && !matches!(b, b'"' | b'\\'));
    if !(MIN_LEN..=MAX_LEN).contains(&value.len()) || !printable {
        return Err(LiteralError::Shape);
    }
    let mut list = LITERALS.write().unwrap_or_else(PoisonError::into_inner);
    if list.iter().any(|v| **v == *value) {
        return Ok(());
    }
    if list.len() >= MAX_LITERALS {
        return Err(LiteralError::Full);
    }
    // Longest first, so [`mask`] masks a value that holds another whole
    // (a token, then its claims on their own) before the shorter one can
    // cut it.
    let at = list.partition_point(|v| v.len() >= value.len());
    list.insert(at, value.into());
    drop(list);
    ANY.store(true, Ordering::Release);
    Ok(())
}

/// True once any value is registered: a writer with nothing to mask skips
/// the work.
#[must_use]
pub fn active() -> bool {
    ANY.load(Ordering::Acquire)
}

/// True when `value` is registered.
#[must_use]
pub fn is_registered(value: &[u8]) -> bool {
    LITERALS
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .any(|v| **v == *value)
}

/// Writes the mask of a match over `out`: `[REDACTED` and `]` around `-`
/// (all `-` when `out` is too short for the brackets, which a registered
/// value never is).
pub fn fill(out: &mut [u8]) {
    out.fill(b'-');
    if out.len() > OPEN.len() {
        out[..OPEN.len()].copy_from_slice(OPEN);
        if let Some(last) = out.last_mut() {
            *last = b']';
        }
    }
}

/// What a mask begins with.
const OPEN: &[u8] = b"[REDACTED";

/// Whether `bytes` hold what [`mask`] leaves in the place of a value.
///
/// That is [`fill`] over at least [`MIN_LEN`] bytes, so not the `[REDACTED]` of an
/// export. Anyone can write the same: it tells that a value may have been there, not
/// which.
#[must_use]
pub fn holds_mask(bytes: &[u8]) -> bool {
    memmem::find_iter(bytes, OPEN).any(|at| {
        let rest = &bytes[at + OPEN.len()..];
        let dashes = rest
            .iter()
            .take(MAX_LEN)
            .take_while(|b| **b == b'-')
            .count();
        OPEN.len() + dashes + 1 >= MIN_LEN && rest.get(dashes) == Some(&b']')
    })
}

/// Masks every registered value in `bytes`, in place. True when one was
/// found.
pub fn mask(bytes: &mut [u8]) -> bool {
    if !ANY.load(Ordering::Acquire) {
        return false;
    }
    let list = LITERALS.read().unwrap_or_else(PoisonError::into_inner);
    let mut found = false;
    for value in list.iter() {
        let finder = memmem::Finder::new(&**value);
        let mut from = 0;
        while let Some(at) = finder.find(&bytes[from..]) {
            let start = from + at;
            fill(&mut bytes[start..start + value.len()]);
            from = start + value.len();
            found = true;
        }
    }
    drop(list);
    found
}

/// A body written in pieces, masked across the joins of its chunks (module
/// docs, "Bodies in chunks"). One per body; nothing it held is lost while
/// [`Stream::finish`] is called at the body's end.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stream {
    held: Vec<u8>,
}

impl Stream {
    /// A stream with nothing held.
    #[must_use]
    pub const fn new() -> Self {
        Self { held: Vec::new() }
    }

    /// The bytes of `chunk`, joined to the tail held back before, that may
    /// be written now, every registered value in them masked. Held back for
    /// the next chunk: the longest suffix that is a proper prefix of a
    /// registered value ([`pending_prefix`]), nothing when there is none.
    /// With nothing registered and nothing held, `chunk` itself.
    pub fn push<'a>(&mut self, chunk: &'a [u8]) -> Cow<'a, [u8]> {
        if !active() && self.held.is_empty() {
            return Cow::Borrowed(chunk);
        }
        let mut joined = std::mem::take(&mut self.held);
        joined.extend_from_slice(chunk);
        mask(&mut joined);
        let at = joined.len() - pending_prefix(&joined);
        self.held = joined.split_off(at);
        Cow::Owned(joined)
    }

    /// The tail still held, masked: the last bytes of the body.
    pub fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.held)
    }

    /// Bytes held back now.
    #[must_use]
    pub const fn held(&self) -> usize {
        self.held.len()
    }
}

/// The length of the longest suffix of `bytes` that is a proper prefix of
/// a registered value: the bytes that could still become one with what
/// follows. 0 when there is none.
#[must_use]
pub fn pending_prefix(bytes: &[u8]) -> usize {
    if !ANY.load(Ordering::Acquire) {
        return 0;
    }
    let list = LITERALS.read().unwrap_or_else(PoisonError::into_inner);
    let mut longest = 0;
    for value in list.iter() {
        let most = (value.len() - 1).min(bytes.len());
        if let Some(k) = (longest + 1..=most)
            .rev()
            .find(|&k| bytes[bytes.len() - k..] == value[..k])
        {
            longest = k;
        }
    }
    drop(list);
    longest
}

/// [`mask`] for text.
pub fn mask_string(text: &mut String) -> bool {
    if !ANY.load(Ordering::Acquire) {
        return false;
    }
    let mut bytes = std::mem::take(text).into_bytes();
    let found = mask(&mut bytes);
    // A match is ASCII and so is its mask: the text stays UTF-8.
    *text = String::from_utf8(bytes)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_registered_value_is_masked_in_place_wherever_it_is() {
        let value = b"lit-core-test-0123456789abcdefABCDEF_x";
        register(value).expect("register");
        assert!(is_registered(value));
        let mut bytes =
            b"GET http://h/lit-core-test-0123456789abcdefABCDEF_x/ca.pem?lit-core-test-0123456789abcdefABCDEF_x"
                .to_vec();
        let len = bytes.len();
        assert!(mask(&mut bytes));
        assert_eq!(bytes.len(), len);
        let text = String::from_utf8(bytes).expect("utf8");
        assert!(!text.contains("lit-core-test"), "{text}");
        assert_eq!(text.matches("[REDACTED").count(), 2, "{text}");
        let mut s = String::from("é lit-core-test-0123456789abcdefABCDEF_x é");
        assert!(mask_string(&mut s));
        assert!(s.starts_with("é [REDACTED-") && s.ends_with("] é"), "{s}");
        let mut other = b"nothing here".to_vec();
        assert!(!mask(&mut other));
        assert_eq!(other, b"nothing here");
        // Twice is once.
        register(value).expect("again");
    }

    /// bn-1yp7x: every mask is recognised, whatever is beside it, and little else.
    #[test]
    fn a_mask_is_known_by_its_shape() {
        for len in [MIN_LEN, MIN_LEN + 1, 100, MAX_LEN] {
            let mut masked = vec![b'x'; len];
            fill(&mut masked);
            assert!(holds_mask(&masked), "{len}");
            let twice = [b"Bearer ", &masked[..], &masked, b"; a"].concat();
            assert!(holds_mask(&twice), "{len}");
            assert!(!holds_mask(&masked[..len - 1]), "{len} without its end");
        }
        let mut short = vec![b'x'; MIN_LEN - 1];
        fill(&mut short);
        for other in [
            &short[..],
            b"[REDACTED]",
            b"[REDACTED",
            b"",
            b"[REDACTED------ ]",
        ] {
            assert!(!holds_mask(other), "{}", String::from_utf8_lossy(other));
        }
        assert!(
            holds_mask(b"[REDACTED [REDACTED------]"),
            "the second one is whole"
        );
    }

    /// bn-1hvi review cr-1z5my4: a value registered before a longer one
    /// that holds it does not cut the longer one: both are masked.
    #[test]
    fn a_value_that_holds_another_is_masked_whole() {
        let inner = b"inner-claims-1hvi-overlap";
        let outer = b"head-1hvi-overlap.inner-claims-1hvi-overlap.tail-1hvi-sig";
        register(inner).expect("inner");
        register(outer).expect("outer");
        let mut text =
            b"Bearer head-1hvi-overlap.inner-claims-1hvi-overlap.tail-1hvi-sig ok".to_vec();
        assert!(mask(&mut text));
        let shown = String::from_utf8(text).expect("utf-8");
        for part in ["head-1hvi-overlap", "tail-1hvi-sig", "inner-claims"] {
            assert!(!shown.contains(part), "{shown}");
        }
        assert!(
            shown.starts_with("Bearer [REDACTED") && shown.ends_with("] ok"),
            "{shown}"
        );
        let mut alone = b"x inner-claims-1hvi-overlap y".to_vec();
        assert!(mask(&mut alone));
        assert!(!String::from_utf8_lossy(&alone).contains("inner-claims"));
    }

    #[test]
    fn short_odd_or_quoted_values_are_refused() {
        for bad in [
            &b"short"[..],
            &[b'a'; MAX_LEN + 1][..],
            b"has a space in it ok",
            b"has\"a-quote-in-it-x",
            b"has\\backslash-in-it",
            "non-ascii-é-value-xyz".as_bytes(),
        ] {
            assert_eq!(register(bad), Err(LiteralError::Shape));
        }
    }

    /// Feeds `pieces` through a stream: what a writer of it writes.
    fn streamed(pieces: &[&[u8]]) -> Vec<u8> {
        let mut stream = Stream::new();
        let mut out = Vec::new();
        for piece in pieces {
            out.extend_from_slice(&stream.push(piece));
        }
        out.extend_from_slice(&stream.finish());
        out
    }

    #[test]
    fn a_value_split_across_chunks_is_masked_wherever_the_split_falls() {
        let value: &[u8] = b"stream-core-test-0123456789abcdefABCDEF_xy";
        register(value).expect("register");
        let mut body = b"before ".to_vec();
        body.extend_from_slice(value);
        body.extend_from_slice(b" after");
        let mut whole = body.clone();
        mask(&mut whole);
        // Two chunks, split at every byte.
        for cut in 0..=body.len() {
            let out = streamed(&[&body[..cut], &body[cut..]]);
            assert_eq!(out, whole, "cut {cut}");
        }
        // Three chunks.
        for a in 1..body.len() {
            for b in a..body.len() {
                let out = streamed(&[&body[..a], &body[a..b], &body[b..]]);
                assert_eq!(out, whole, "cuts {a} {b}");
            }
        }
        // Chunks shorter than the value.
        let small: Vec<&[u8]> = body.chunks(5).collect();
        assert_eq!(streamed(&small), whole);
        let ones: Vec<&[u8]> = body.chunks(1).collect();
        assert_eq!(streamed(&ones), whole);
    }

    #[test]
    fn a_stream_holds_back_exactly_the_beginning_of_a_value() {
        let value: &[u8] = b"stream-hold-test-0123456789abcdefABCDEF_xy";
        register(value).expect("register");
        // Ordinary data is released at once: a live event stays readable.
        let mut stream = Stream::new();
        assert_eq!(&*stream.push(b"data: one\n\n"), b"data: one\n\n");
        assert_eq!(stream.held(), 0);
        // A chunk ending in the first k bytes of the value holds exactly k.
        for k in 1..value.len() {
            let mut chunk = b"data: one\n\n".to_vec();
            chunk.extend_from_slice(&value[..k]);
            let mut stream = Stream::new();
            let out = stream.push(&chunk);
            assert_eq!(stream.held(), k, "k {k}");
            assert_eq!(&*out, b"data: one\n\n", "k {k}");
            // A next chunk that does not go on with the value releases it.
            let out = stream.push(b"!");
            assert_eq!(stream.held(), 0, "k {k}");
            let mut rest = value[..k].to_vec();
            rest.push(b'!');
            assert_eq!(&*out, &rest[..], "k {k}");
        }
        // The whole value is masked, not held.
        let mut stream = Stream::new();
        let out = stream.push(value);
        assert_eq!(stream.held(), 0);
        assert!(out.starts_with(b"[REDACTED"));
        assert_eq!(stream.finish(), Vec::<u8>::new());
    }

    #[test]
    fn the_mask_keeps_the_length() {
        let mut out = [0_u8; 20];
        fill(&mut out);
        assert_eq!(&out, b"[REDACTED----------]");
        let mut short = [0_u8; 4];
        fill(&mut short);
        assert_eq!(&short, b"----");
    }
}
