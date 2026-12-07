//! A record of the redactor's own reads (bn-2k90, review th-3tvs3p).
//!
//! The structure check of a macro step ([`crate::macros`]) compares the
//! renderings of a body by what the redactor reads in them. It does not
//! parse the body again: it runs the redactor's own readers (the form,
//! JSON, multipart, HTML and XML readers) with a recording on, and they
//! note, as they go, each token they read and the decision they make for
//! it (the decoded name and whether its value is masked). With no
//! recording on (every export), a note does nothing.
//!
//! Review th-196jzg: a recording keeps no list. Each note is fed, framed by
//! its lengths, to a running SHA-256, so a recording is its digest and its
//! note count, in constant memory with nothing allocated per note; and
//! each note is charged to the work meter ([`super::work`]) first, so
//! the meter's limit bounds the work. A note past the meter fails the
//! recording.

use std::cell::RefCell;

use sha2::{Digest, Sha256};

use super::work;

thread_local! {
    /// The recording of this thread, when one is on.
    static RECORD: RefCell<Option<Recording>> = const { RefCell::new(None) };
}

struct Recording {
    hash: Sha256,
    notes: u64,
    /// A reader stopped before the end (the redactor masks the rest), or
    /// the work meter ran out.
    failed: bool,
}

/// What a whole read noted: the digest of every note, in order, and how
/// many there were.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    digest: [u8; 32],
    notes: u64,
}

/// Runs `f` (which says whether its read was whole) with a recording on:
/// its [`Record`], or `None` when the read was not whole, a reader noted a
/// failure or the work meter ran out.
pub fn recorded(f: impl FnOnce() -> bool) -> Option<Record> {
    /// Ends the recording, even when `f` unwinds.
    struct End;
    impl Drop for End {
        fn drop(&mut self) {
            RECORD.with(|r| r.borrow_mut().take());
        }
    }
    RECORD.with(|r| {
        *r.borrow_mut() = Some(Recording {
            hash: Sha256::new(),
            notes: 0,
            failed: false,
        });
    });
    let end = End;
    let whole = f();
    let recording = RECORD.with(|r| r.borrow_mut().take());
    drop(end);
    let recording = recording?;
    (whole && !recording.failed).then(|| Record {
        digest: recording.hash.finalize().into(),
        notes: recording.notes,
    })
}

/// Whether a recording is on (to skip work done only for a note).
pub fn active() -> bool {
    RECORD.with(|r| r.borrow().is_some())
}

/// Notes one token made of `parts`.
pub fn note(parts: &[&[u8]]) {
    decisions(parts, &[]);
}

/// Notes one token made of `parts`, with one decision per flag.
pub fn decisions(parts: &[&[u8]], flags: &[bool]) {
    RECORD.with(|r| {
        let mut r = r.borrow_mut();
        let Some(recording) = r.as_mut() else {
            return;
        };
        if recording.failed {
            return;
        }
        let len = parts
            .iter()
            .map(|p| p.len())
            .fold(flags.len(), usize::saturating_add);
        if !work::charge(work::PART.saturating_add(len)) {
            recording.failed = true;
            return;
        }
        // Each part and the flags framed by their lengths, so no two
        // different notes hash the same bytes.
        let frame = |n: usize| u64::try_from(n).unwrap_or(u64::MAX).to_le_bytes();
        recording.hash.update(frame(parts.len()));
        for part in parts {
            recording.hash.update(frame(part.len()));
            recording.hash.update(part);
        }
        recording.hash.update(frame(flags.len()));
        for &flag in flags {
            recording.hash.update([u8::from(flag)]);
        }
        recording.notes += 1;
    });
}

/// Notes that a reader stopped before the end.
pub fn fail() {
    RECORD.with(|r| {
        if let Some(recording) = r.borrow_mut().as_mut() {
            recording.failed = true;
        }
    });
}
