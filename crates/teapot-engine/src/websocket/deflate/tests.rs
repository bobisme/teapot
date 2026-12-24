use super::*;

fn headers(value: &str) -> Headers {
    let mut h = Headers::new();
    if !value.is_empty() {
        h.push("Sec-WebSocket-Extensions", value);
    }
    h
}

const TAKEOVER: Direction = Direction {
    takeover: true,
    window_bits: 15,
};
const FRESH: Direction = Direction {
    takeover: false,
    window_bits: 15,
};

fn deflate(deflater: &mut Deflater, payload: &[u8]) -> Vec<u8> {
    let mut message = std::pin::pin!(deflater.message(payload));
    let mut task = std::task::Context::from_waker(std::task::Waker::noop());
    // It only ever yields, so polling again is enough.
    loop {
        if let std::task::Poll::Ready(wire) = message.as_mut().poll(&mut task) {
            return wire.expect("compressed");
        }
    }
}

/// Everything `wire` inflates to, fed in pieces of `piece` bytes.
fn inflate(inflater: &mut Inflater, wire: &[u8], piece: usize) -> Result<Vec<u8>, Unreadable> {
    inflater.begin();
    let mut out = Vec::new();
    for mut input in wire.chunks(piece.max(1)).chain([&TAIL[..]]) {
        loop {
            let (used, made) = inflater.step(input)?;
            let full = made.len() == STEP;
            out.extend_from_slice(made);
            input = &input[used..];
            if input.is_empty() && !full {
                break;
            }
        }
    }
    Ok(out)
}

#[test]
fn only_a_valid_permessage_deflate_offer_is_forwarded() {
    for offer in [
        "permessage-deflate",
        "permessage-deflate; client_max_window_bits",
        "Permessage-Deflate; server_max_window_bits=\"10\"; client_no_context_takeover",
        "permessage-deflate; server_no_context_takeover, permessage-deflate",
    ] {
        assert!(forwardable(&headers(offer)), "{offer}");
    }
    for offer in [
        "",
        "x-other",
        "permessage-deflate, x-other",
        "permessage-deflate; x=1",
        "permessage-deflate; server_max_window_bits",
        "permessage-deflate; server_max_window_bits=16",
        "permessage-deflate; server_max_window_bits=08",
        "permessage-deflate; client_max_window_bits=9; client_max_window_bits=9",
        "permessage-deflate; server_no_context_takeover=1",
        "permessage-deflate;",
    ] {
        assert!(!forwardable(&headers(offer)), "{offer}");
    }
}

#[test]
fn an_answer_is_read_against_the_offer() {
    let browser = "permessage-deflate; client_max_window_bits";
    let params = |answer: &str| match negotiate(&headers(browser), &headers(answer)) {
        Answer::Deflate(params) => params,
        other => panic!("{answer}: {other:?}"),
    };
    assert_eq!(params("permessage-deflate").client, TAKEOVER);
    let smaller = params(
        "permessage-deflate; client_max_window_bits=9; server_no_context_takeover; server_max_window_bits=12",
    );
    assert_eq!(
        (smaller.client.takeover, smaller.client.window_bits),
        (true, 9)
    );
    assert_eq!(
        (smaller.server.takeover, smaller.server.window_bits),
        (false, 12)
    );

    assert_eq!(negotiate(&headers(browser), &headers("")), Answer::None);
    let strict = "permessage-deflate; server_max_window_bits=10; server_no_context_takeover";
    for (offer, answer) in [
        ("", "permessage-deflate"),
        (browser, "x-other"),
        (browser, "permessage-deflate, permessage-deflate"),
        (browser, "permessage-deflate; client_max_window_bits"),
        (
            "permessage-deflate",
            "permessage-deflate; client_max_window_bits=15",
        ),
        (
            "permessage-deflate; client_max_window_bits=9",
            "permessage-deflate; client_max_window_bits=10",
        ),
        (strict, "permessage-deflate; server_no_context_takeover"),
        (strict, "permessage-deflate; server_max_window_bits=10"),
        (
            strict,
            "permessage-deflate; server_max_window_bits=11; server_no_context_takeover",
        ),
    ] {
        assert_eq!(
            negotiate(&headers(offer), &headers(answer)),
            Answer::Invalid,
            "{offer} / {answer}"
        );
    }
}

/// RFC 7692 section 7.2.3: the examples' bytes, with and without a window
/// kept from the message before.
#[test]
fn the_examples_of_the_rfc_are_read() {
    let mut inflater = Inflater::new(TAKEOVER);
    let first = [0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00];
    let again = [0xf2, 0x00, 0x11, 0x00, 0x00];
    assert_eq!(inflate(&mut inflater, &first, 1).expect("first"), b"Hello");
    assert_eq!(inflate(&mut inflater, &again, 9).expect("again"), b"Hello");
    let stored = [
        0x00, 0x05, 0x00, 0xfa, 0xff, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x00,
    ];
    assert_eq!(
        inflate(&mut inflater, &stored, 3).expect("stored"),
        b"Hello"
    );
    // A final block: read when each message stands alone.
    let last = [0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x00];
    assert_eq!(
        inflate(&mut Inflater::new(FRESH), &last, 9).expect("final"),
        b"Hello"
    );
    assert_eq!(
        inflate(&mut inflater, &last, 9),
        Err(Unreadable::FinalBlock)
    );
}

#[test]
fn what_is_compressed_here_reads_back_in_either_mode() {
    let long: Vec<u8> = (0..300_000_u32)
        .flat_map(|i| (i.wrapping_mul(2_654_435_761) >> 13).to_le_bytes())
        .collect();
    let run = vec![7; 200_000];
    for how in [TAKEOVER, FRESH] {
        let mut deflater = Deflater::new(how).expect("full window");
        let mut inflater = Inflater::new(how);
        for payload in [&b"one"[..], b"one one one", &long, &run, b"end"] {
            let wire = deflate(&mut deflater, payload);
            assert!(inflate(&mut inflater, &wire, 5000).expect("valid") == payload);
        }
    }
    assert!(
        Deflater::new(Direction {
            takeover: true,
            window_bits: 12
        })
        .is_none()
    );
}

#[test]
fn a_bomb_stops_at_the_bound_and_bad_bytes_are_named() {
    let zeros = vec![0_u8; 70 * 1024 * 1024];
    let wire = deflate(&mut Deflater::new(TAKEOVER).expect("window"), &zeros);
    assert!(wire.len() < 100 * 1024, "{}", wire.len());
    let mut inflater = Inflater::new(FRESH);
    assert_eq!(
        inflate(&mut inflater, &wire, 16 * 1024),
        Err(Unreadable::TooLarge)
    );
    assert_eq!(
        inflate(&mut inflater, &[0xff; 20], 20),
        Err(Unreadable::Corrupt)
    );
    // Each message stands alone, so the next one is read.
    let wire = deflate(&mut Deflater::new(FRESH).expect("window"), b"next");
    assert_eq!(inflate(&mut inflater, &wire, 1).expect("next"), b"next");
}
