use proptest::prelude::*;

use super::*;

/// One frame as a test writes it.
#[derive(Debug, Clone)]
struct F {
    fin: bool,
    rsv: u8,
    opcode: u8,
    payload: Vec<u8>,
    mask: Option<[u8; 4]>,
}

fn encode(f: &F) -> Vec<u8> {
    let mut out = vec![(u8::from(f.fin) << 7) | (f.rsv << 4) | f.opcode];
    let mask_bit = if f.mask.is_some() { 0x80 } else { 0 };
    let n = f.payload.len();
    if n < 126 {
        out.push(mask_bit | u8::try_from(n).expect("small"));
    } else if let Ok(m) = u16::try_from(n) {
        out.push(mask_bit | 0x7e);
        out.extend_from_slice(&m.to_be_bytes());
    } else {
        out.push(mask_bit | 0x7f);
        out.extend_from_slice(&(n as u64).to_be_bytes());
    }
    match f.mask {
        Some(key) => {
            out.extend_from_slice(&key);
            out.extend(f.payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
        }
        None => out.extend_from_slice(&f.payload),
    }
    out
}

const KEY: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];

fn client(opcode: u8, fin: bool, payload: &[u8]) -> F {
    F {
        fin,
        rsv: 0,
        opcode,
        payload: payload.to_vec(),
        mask: Some(KEY),
    }
}

fn server(opcode: u8, fin: bool, payload: &[u8]) -> F {
    F {
        mask: None,
        ..client(opcode, fin, payload)
    }
}

fn run(direction: WsDirection, cap: u64, chunks: &[&[u8]]) -> Vec<Observed> {
    let mut o = Observer::new(direction, cap, false);
    let mut out = Vec::new();
    for chunk in chunks {
        o.feed(chunk, &mut out);
    }
    out
}

fn message(opcode: WsOpcode, payload: &[u8]) -> Observed {
    Observed::Message(Captured {
        opcode,
        payload: payload.to_vec(),
        observed_len: payload.len() as u64,
        completeness: Completeness::Complete,
        compressed: false,
    })
}

#[test]
fn a_masked_client_text_is_captured_unmasked() {
    let bytes = encode(&client(1, true, b"hello"));
    assert_eq!(
        run(WsDirection::ClientToServer, 100, &[&bytes]),
        [message(WsOpcode::Text, b"hello")]
    );
}

#[test]
fn fragments_are_joined_and_a_ping_between_them_comes_first() {
    let mut bytes = encode(&server(1, false, b"hel"));
    bytes.extend(encode(&server(9, true, b"p")));
    bytes.extend(encode(&server(0, false, b"lo ")));
    bytes.extend(encode(&server(0, true, b"world")));
    assert_eq!(
        run(WsDirection::ServerToClient, 100, &[&bytes]),
        [
            message(WsOpcode::Ping, b"p"),
            message(WsOpcode::Text, b"hello world")
        ]
    );
}

#[test]
fn close_code_and_reason_are_read_and_a_frame_after_close_stops_capture() {
    let mut payload = 1000_u16.to_be_bytes().to_vec();
    payload.extend_from_slice(b"bye");
    let mut bytes = encode(&server(8, true, &payload));
    bytes.extend(encode(&server(1, true, b"late")));
    let out = run(WsDirection::ServerToClient, 100, &[&bytes]);
    let Observed::Message(close) = &out[0] else {
        panic!("{out:?}");
    };
    assert_eq!(
        close.close_code_and_reason(),
        Some((1000, "bye".to_owned()))
    );
    assert_eq!(out[1], Observed::Stopped(Violation::FrameAfterClose));
    assert_eq!(out.len(), 2);
}

#[test]
fn a_message_over_the_cap_is_truncated_with_its_full_length() {
    let payload = vec![7_u8; 300];
    let mut bytes = encode(&client(2, false, &payload[..200]));
    bytes.extend(encode(&client(0, true, &payload[200..])));
    let out = run(WsDirection::ClientToServer, 64, &[&bytes]);
    assert_eq!(
        out,
        [Observed::Message(Captured {
            opcode: WsOpcode::Binary,
            payload: vec![7; 64],
            observed_len: 300,
            completeness: Completeness::Truncated,
            compressed: false,
        })]
    );
}

#[test]
fn a_huge_declared_length_allocates_nothing_up_front() {
    // 2^62 bytes declared; three arrive.
    let mut bytes = vec![0x82, 127];
    bytes.extend_from_slice(&(1_u64 << 62).to_be_bytes());
    bytes.extend_from_slice(b"abc");
    let mut o = Observer::new(WsDirection::ServerToClient, 1 << 20, false);
    let mut out = Vec::new();
    o.feed(&bytes, &mut out);
    assert_eq!(out, []);
    assert!(
        o.data
            .as_ref()
            .is_some_and(|a| a.payload.capacity() <= 64 * 1024)
    );
    o.finish(&mut out);
    let [Observed::Message(m)] = out.as_slice() else {
        panic!("{out:?}");
    };
    assert_eq!(
        (m.payload.as_slice(), m.completeness),
        (&b"abc"[..], Completeness::Interrupted)
    );
}

#[test]
fn violations_stop_capture_once() {
    let cases: [(WsDirection, Vec<u8>, Violation); 9] = [
        (
            WsDirection::ClientToServer,
            encode(&server(1, true, b"x")),
            Violation::UnmaskedClientFrame,
        ),
        (
            WsDirection::ServerToClient,
            encode(&client(1, true, b"x")),
            Violation::MaskedServerFrame,
        ),
        (
            WsDirection::ServerToClient,
            encode(&F {
                rsv: 4,
                ..server(1, true, b"x")
            }),
            Violation::ReservedBits,
        ),
        (
            WsDirection::ServerToClient,
            encode(&server(3, true, b"x")),
            Violation::UnknownOpcode(3),
        ),
        (
            WsDirection::ServerToClient,
            encode(&server(9, false, b"x")),
            Violation::FragmentedControl,
        ),
        (
            WsDirection::ServerToClient,
            encode(&server(9, true, &[0; 126])),
            Violation::LongControl,
        ),
        (
            WsDirection::ServerToClient,
            encode(&server(0, true, b"x")),
            Violation::StrayContinuation,
        ),
        (
            WsDirection::ServerToClient,
            [
                encode(&server(1, false, b"a")),
                encode(&server(2, true, b"b")),
            ]
            .concat(),
            Violation::InterleavedMessage,
        ),
        (
            WsDirection::ServerToClient,
            [0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 0].to_vec(),
            Violation::BadLength,
        ),
    ];
    for (direction, mut bytes, violation) in cases {
        // Anything after the violation is ignored.
        bytes.extend(encode(&server(1, true, b"after")));
        bytes.extend(encode(&client(1, true, b"after")));
        let out = run(direction, 100, &[&bytes]);
        assert_eq!(
            out.last(),
            Some(&Observed::Stopped(violation)),
            "{violation:?}"
        );
        assert_eq!(
            out.iter()
                .filter(|o| matches!(o, Observed::Stopped(_)))
                .count(),
            1
        );
    }
}

#[test]
fn rsv1_marks_a_compressed_message_only_when_an_extension_was_negotiated() {
    let bytes = encode(&F {
        rsv: 4,
        ..server(1, true, b"\xf2\x48")
    });
    let mut o = Observer::new(WsDirection::ServerToClient, 100, true);
    let mut out = Vec::new();
    o.feed(&bytes, &mut out);
    let [Observed::Message(m)] = out.as_slice() else {
        panic!("{out:?}");
    };
    assert!(m.compressed);
    assert_eq!(m.payload, b"\xf2\x48");
    // RSV1 on a control frame is still a violation.
    let ping = encode(&F {
        rsv: 4,
        ..server(9, true, b"")
    });
    out.clear();
    o.feed(&ping, &mut out);
    assert_eq!(out, [Observed::Stopped(Violation::ReservedBits)]);
}

// ---- properties -------------------------------------------------------------

fn frame_seq(direction: WsDirection) -> impl Strategy<Value = Vec<F>> {
    let masked = direction == WsDirection::ClientToServer;
    // Messages of 1 to 3 fragments, each maybe preceded by a control frame.
    let one = (
        prop_oneof![Just(1_u8), Just(2)],
        prop::collection::vec(prop::collection::vec(any::<u8>(), 0..300), 1..4),
        prop::option::of((
            prop_oneof![Just(9_u8), Just(10)],
            prop::collection::vec(any::<u8>(), 0..126),
        )),
        any::<[u8; 4]>(),
    );
    prop::collection::vec(one, 0..6).prop_map(move |messages| {
        let mut frames = Vec::new();
        for (opcode, parts, control, key) in messages {
            let mask = masked.then_some(key);
            let last = parts.len() - 1;
            for (i, payload) in parts.into_iter().enumerate() {
                if i == 1
                    && let Some((op, p)) = &control
                {
                    frames.push(F {
                        fin: true,
                        rsv: 0,
                        opcode: *op,
                        payload: p.clone(),
                        mask,
                    });
                }
                frames.push(F {
                    fin: i == last,
                    rsv: 0,
                    opcode: if i == 0 { opcode } else { 0 },
                    payload,
                    mask,
                });
            }
        }
        frames
    })
}

/// Splits `bytes` at the given cut points (taken modulo the length).
fn split(bytes: &[u8], cuts: &[usize]) -> Vec<Vec<u8>> {
    if bytes.is_empty() {
        return vec![Vec::new()];
    }
    let mut points: Vec<usize> = cuts.iter().map(|c| c % bytes.len()).collect();
    points.sort_unstable();
    points.dedup();
    let mut out = Vec::new();
    let mut from = 0;
    for p in points {
        out.push(bytes[from..p].to_vec());
        from = p;
    }
    out.push(bytes[from..].to_vec());
    out
}

proptest! {
    #[test]
    fn any_split_yields_the_same_messages(
        client_side in any::<bool>(),
        frames in frame_seq(WsDirection::ClientToServer),
        cuts in prop::collection::vec(any::<usize>(), 0..40),
        cap in 1_u64..400,
    ) {
        let direction = if client_side { WsDirection::ClientToServer } else { WsDirection::ServerToClient };
        let frames: Vec<F> = frames
            .into_iter()
            .map(|f| if client_side { f } else { F { mask: None, ..f } })
            .collect();
        let bytes: Vec<u8> = frames.iter().flat_map(encode).collect();
        let whole = run(direction, cap, &[&bytes]);
        let pieces = split(&bytes, &cuts);
        let refs: Vec<&[u8]> = pieces.iter().map(Vec::as_slice).collect();
        prop_assert_eq!(&run(direction, cap, &refs), &whole);
        // One byte at a time too.
        let bytewise: Vec<&[u8]> = bytes.chunks(1).collect();
        prop_assert_eq!(&run(direction, cap, &bytewise), &whole);
        // No violation in a well-formed stream; every message within the cap.
        let data = frames.iter().filter(|f| f.fin && f.opcode < 8).count()
            + frames.iter().filter(|f| f.opcode >= 8).count();
        prop_assert_eq!(whole.len(), data);
        for o in &whole {
            let Observed::Message(m) = o else { return Err(TestCaseError::fail("stopped")) };
            prop_assert!(m.payload.len() as u64 <= cap);
            prop_assert_eq!(m.completeness == Completeness::Truncated, m.observed_len > cap);
        }
    }

    #[test]
    fn hostile_bytes_never_panic_and_stay_within_the_cap(
        bytes in prop::collection::vec(any::<u8>(), 0..2000),
        cuts in prop::collection::vec(any::<usize>(), 0..20),
        client_side in any::<bool>(),
        compressed_ok in any::<bool>(),
        cap in 0_u64..256,
    ) {
        let direction = if client_side { WsDirection::ClientToServer } else { WsDirection::ServerToClient };
        let mut whole = Vec::new();
        let mut a = Observer::new(direction, cap, compressed_ok);
        a.feed(&bytes, &mut whole);
        a.finish(&mut whole);
        let mut parts = Vec::new();
        let mut b = Observer::new(direction, cap, compressed_ok);
        for piece in split(&bytes, &cuts) {
            b.feed(&piece, &mut parts);
            for o in &parts {
                if let Observed::Message(m) = o {
                    prop_assert!(m.payload.len() as u64 <= cap);
                }
            }
            if let Some(d) = &b.data {
                prop_assert!(d.payload.len() as u64 <= cap);
                prop_assert!(d.payload.capacity() as u64 <= 2 * cap.max(1) + 64 * 1024);
            }
        }
        b.finish(&mut parts);
        prop_assert_eq!(parts, whole);
    }
}
