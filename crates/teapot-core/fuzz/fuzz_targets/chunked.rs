//! Fuzz target: chunked reader (bn-3gj; bn-24k adds the CI run and seeds).
//!
//! Two checks per input. The first byte picks the limits and a split point.
//!
//! 1. The rest is decoded as a chunked body, whole, split in two, and one
//!    byte at a time: the decoded bytes, the ending and the bytes taken must
//!    agree, `Data` ranges must lie inside the bytes taken, and the decoder
//!    must never hold more than one chunk-size line and one trailer section.
//! 2. The rest is also used as a body, chunked with sizes taken from its own
//!    bytes, and decoding that must give the body back and stop exactly at
//!    its end.
//!
//! Build: `cargo fuzz build -s none chunked` in `crates/teapot-core`.

#![no_main]

use teapot_core::codec::chunked::{ChunkedDecoder, Decoded, MAX_CHUNK_SIZE_DIGITS};
use teapot_core::codec::limits::Limits;

#[derive(Debug, PartialEq, Eq)]
enum Ending {
    NeedMore,
    Done(Vec<u8>),
    Error(String, u64),
}

fn decode(limits: Limits, chunks: &[&[u8]]) -> (Vec<u8>, Ending, usize) {
    let bound = limits.max_head_bytes + MAX_CHUNK_SIZE_DIGITS + limits.max_chunk_extension_bytes + 3;
    let mut decoder = ChunkedDecoder::new(limits);
    let mut data = Vec::new();
    let mut taken = 0;
    for chunk in chunks {
        let mut piece: &[u8] = chunk;
        loop {
            let (used, step) = decoder.step(piece);
            assert!(used <= piece.len());
            assert!(decoder.buffered_len() <= bound);
            taken += used;
            match step {
                Decoded::Data(range) => {
                    assert!(range.start <= range.end && range.end <= used);
                    data.extend_from_slice(&piece[range]);
                }
                Decoded::NeedMore => {
                    assert_eq!(used, piece.len());
                    break;
                }
                Decoded::Done(trailers) => return (data, Ending::Done(trailers.raw), taken),
                Decoded::Error(error, at) => return (data, Ending::Error(error.to_string(), at), taken),
            }
            piece = &piece[used..];
        }
    }
    (data, Ending::NeedMore, taken)
}

/// Chunks `body` using sizes from `sizes` (cycled, each 1..=256).
fn encode(body: &[u8], sizes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = body;
    let mut i = 0;
    while !rest.is_empty() {
        let size = sizes.get(i % sizes.len().max(1)).map_or(1, |&s| usize::from(s) + 1);
        let n = size.min(rest.len());
        out.extend_from_slice(format!("{n:X}\r\n").as_bytes());
        out.extend_from_slice(&rest[..n]);
        out.extend_from_slice(b"\r\n");
        rest = &rest[n..];
        i += 1;
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&control, input)) = data.split_first() else {
        return;
    };
    let limits = if control & 1 == 0 {
        Limits::default()
    } else {
        Limits::default()
            .with_max_head_bytes(64)
            .with_max_header_lines(3)
            .with_max_chunk_extension_bytes(8)
    };
    let cut = usize::from(control >> 1) * input.len() / 127;
    let (a, b) = input.split_at(cut.min(input.len()));

    let whole = decode(limits, &[input]);
    assert_eq!(whole, decode(limits, &[a, b]));
    if input.len() <= 1024 {
        let bytes: Vec<&[u8]> = input.chunks(1).collect();
        assert_eq!(whole, decode(limits, &bytes));
    }

    let wire = encode(input, a);
    let mut with_after = wire.clone();
    with_after.extend_from_slice(b"NEXT");
    let (body, ending, taken) = decode(limits, &[&with_after]);
    assert_eq!(body, input);
    assert_eq!(ending, Ending::Done(b"\r\n".to_vec()));
    assert_eq!(taken, wire.len());
});
