//! Fuzz target: framing decision and body reading (bn-3gj; bn-24k adds the
//! CI run and seeds).
//!
//! The first byte picks request or response, the method a response
//! answers, default or small limits, and where to split the rest. The rest
//! is read as a stream of messages by the message reader (resuming after
//! each one), whole and split, and the two runs must agree once adjacent
//! body chunks are merged. Checked on every step: the reader holds no more
//! than its limits allow, `leftover` is the input after `consumed`, a
//! `Framing` follows every `Head`, and an ambiguous framing is followed by
//! `Malformed` and never by a body.
//!
//! Build: `cargo fuzz build -s none framing` in `crates/teapot-core`.
//! Seeds: `crates/teapot-core/tests/corpus/bodies/` (prefix one control byte).

#![no_main]

use teapot_core::codec::event::Event;
use teapot_core::codec::framing::Framing;
use teapot_core::codec::limits::Limits;
use teapot_core::codec::reader::{MessageReader, Step};

const METHODS: [&[u8]; 4] = [b"GET", b"HEAD", b"CONNECT", b"POST"];

fn bound(limits: Limits) -> usize {
    // Partial head + read-ahead + trailer section + one chunk-size line.
    limits.max_head_bytes * 2 + limits.max_read_ahead + limits.max_chunk_extension_bytes + 19
}

fn run(mut reader: MessageReader, limits: Limits, chunks: &[&[u8]]) -> (Vec<Event>, Vec<u8>) {
    let mut events: Vec<Event> = Vec::new();
    let mut push = |event: Event| {
        if let (Some(Event::BodyChunk(last)), Event::BodyChunk(more)) = (events.last_mut(), &event) {
            last.extend_from_slice(more);
        } else {
            events.push(event);
        }
    };
    let mut rest = Vec::new();
    'outer: for (i, chunk) in chunks.iter().enumerate() {
        let mut buf: &[u8] = chunk;
        loop {
            let step = reader.feed(buf);
            assert!(reader.buffered_len() <= bound(limits));
            match step {
                Step::NeedMore => break,
                Step::Event { event, consumed, leftover } => {
                    assert_eq!(leftover, &buf[consumed..]);
                    push(event);
                    buf = leftover;
                }
                Step::Paused { consumed, leftover } => {
                    assert_eq!(leftover, &buf[consumed..]);
                    // For responses `resume` keeps the last request's method.
                    let _ = reader.resume();
                    buf = leftover;
                }
                Step::Stopped { leftover, .. } => {
                    rest = reader.take_read_ahead();
                    rest.extend_from_slice(leftover);
                    for later in &chunks[i + 1..] {
                        rest.extend_from_slice(later);
                    }
                    break 'outer;
                }
            }
        }
    }
    if reader.stopped().is_none() {
        loop {
            if let Some(event) = reader.close() {
                push(event);
            } else if !reader.resume() {
                break;
            }
        }
        rest = reader.take_read_ahead();
    }
    (events, rest)
}

fn check(events: &[Event]) {
    for (i, event) in events.iter().enumerate() {
        if let Event::Framing(framing) = event {
            assert!(matches!(events.get(i.wrapping_sub(1)), Some(Event::Head(_))));
            if let Framing::Ambiguous(_) = framing {
                assert!(matches!(events.get(i + 1), Some(Event::Malformed(_))));
                assert_eq!(i + 2, events.len());
            }
        }
        if let Event::Head(_) = event {
            assert!(matches!(events.get(i + 1), Some(Event::Framing(_))));
        }
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&control, input)) = data.split_first() else {
        return;
    };
    let limits = if control & 2 == 0 {
        Limits::default()
    } else {
        Limits::default()
            .with_max_head_bytes(96)
            .with_max_header_lines(4)
            .with_max_start_line_bytes(40)
            .with_max_read_ahead(24)
            .with_max_chunk_extension_bytes(8)
    };
    let reader = if control & 1 == 0 {
        MessageReader::requests(limits)
    } else {
        MessageReader::responses(METHODS[usize::from((control >> 2) & 3)], limits)
    };
    let cut = usize::from(control >> 4) * input.len() / 15;
    let (a, b) = input.split_at(cut.min(input.len()));

    let whole = run(reader.clone(), limits, &[input]);
    let split = run(reader.clone(), limits, &[a, b]);
    assert_eq!(whole, split);
    let bytes: Vec<&[u8]> = input.chunks(1).collect();
    if input.len() <= 512 {
        assert_eq!(whole, run(reader, limits, &bytes));
    }
    check(&whole.0);
});
