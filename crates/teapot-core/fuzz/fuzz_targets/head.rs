//! Fuzz target: head parsing (bn-136; bn-24k adds the CI run and seeds).
//!
//! The first byte picks request or response, default or small limits, and
//! where to split the rest. The rest is parsed as a stream of heads (each
//! head's leftover fed back in), whole and split, and the two runs must
//! agree. Checked on every event: nothing over a limit, anomaly offsets
//! inside the head, and httparse never disagreeing with the scanner on a
//! head it accepted.
//!
//! Build: `cargo fuzz build -s none head` in `crates/teapot-core`.
//! Seeds: `crates/teapot-core/tests/corpus/heads/` (prefix one control byte).

#![no_main]

use teapot_core::codec::event::Event;
use teapot_core::codec::head::{Feed, HeadParser, MessageKind, ParsedBy, Refusal};
use teapot_core::codec::limits::Limits;

fn parse_stream(kind: MessageKind, limits: Limits, chunks: &[&[u8]]) -> Vec<Event> {
    let mut parser = HeadParser::new(kind, limits);
    let mut events = Vec::new();
    for chunk in chunks {
        let mut rest = chunk.to_vec();
        loop {
            match parser.feed(&rest) {
                Feed::NeedMore => break,
                Feed::Done(done) => {
                    assert_eq!(done.leftover, rest[done.consumed..]);
                    events.push(done.event);
                    rest = done.leftover;
                }
            }
        }
        assert!(parser.buffered().len() <= limits.max_head_bytes);
    }
    events
}

fn check(event: &Event, limits: Limits) {
    match event {
        Event::Head(head) => {
            assert!(head.raw.len() <= limits.max_head_bytes);
            assert!(head.headers.len() <= limits.max_header_lines);
            assert!(
                !matches!(
                    head.parsed_by,
                    ParsedBy::Scanner(Refusal::Disagreed | Refusal::Incomplete)
                ),
                "httparse and the scanner disagree: {:?} on {}",
                head.parsed_by,
                head.raw.escape_ascii()
            );
            for anomaly in &head.anomalies {
                assert!(anomaly.offset.is_some_and(|o| o < head.raw.len() as u64));
            }
        }
        Event::HeadOverLimit(over) => {
            assert!(over.raw.len() <= limits.max_head_bytes);
            assert!(over.headers.len() <= limits.max_header_lines + 1);
        }
        _ => {}
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&control, input)) = data.split_first() else {
        return;
    };
    let kind = if control & 1 == 0 {
        MessageKind::Request
    } else {
        MessageKind::Response
    };
    let limits = if control & 2 == 0 {
        Limits::default()
    } else {
        Limits::default()
            .with_max_head_bytes(96)
            .with_max_header_lines(4)
            .with_max_start_line_bytes(40)
    };
    let cut = usize::from(control >> 2) * input.len() / 63;
    let (a, b) = input.split_at(cut.min(input.len()));

    let whole = parse_stream(kind, limits, &[input]);
    let split = parse_stream(kind, limits, &[a, b]);
    assert_eq!(whole, split);
    for event in &whole {
        check(event, limits);
    }
});
