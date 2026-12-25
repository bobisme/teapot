//! bn-1j3ob: a header list over teapot's limit ends its own stream. The others go on, and
//! the HPACK tables stay in step with the server's.

use super::*;

/// teapot's limit in these tests.
const LIMIT: usize = 65_536;
/// Literal fields that go into the table, and that do not.
const INDEXED: u8 = 0x40;
const PLAIN: u8 = 0x00;
/// The newest entry of the table.
const NEWEST: u8 = 0xbe;

/// A field with a new name of one letter, uncompressed.
fn field(kind: u8, name: u8, value: u8, len: usize) -> Vec<u8> {
    let mut out = vec![kind, 1, name];
    if len < 0x7f {
        out.push(u8::try_from(len).expect("short"));
    } else {
        out.push(0x7f);
        let mut rest = len - 0x7f;
        while rest >= 0x80 {
            out.push(rest.to_le_bytes()[0] | 0x80);
            rest >>= 7;
        }
        out.push(rest.to_le_bytes()[0]);
    }
    out.resize(out.len() + len, value);
    out
}

/// The size of a list with a status and one [`field`] of `len` is 75 more.
fn block(status: &[u8], len: usize) -> Vec<u8> {
    [status, &field(PLAIN, b'l', b'l', len)].concat()
}

async fn too_large(cx: &Cx, stream: &mut ResponseStream) -> usize {
    match within(cx, stream, 1).await {
        Some(ResponseEvent::End(Err(Failure::HeadersTooLarge { bytes, limit }))) => {
            assert_eq!(limit as usize, LIMIT);
            bytes
        }
        other => panic!("{other:?}"),
    }
}

/// The response has the field `name`, and ends well.
async fn has_field(cx: &Cx, stream: &mut ResponseStream, name: u8, value: &[u8]) {
    let event = within(cx, stream, 1).await;
    let Some(ResponseEvent::Head(head, _)) = event else {
        panic!("{event:?}");
    };
    let mut fields = head.headers.into_iter();
    assert!(
        fields.any(|field| field.name() == [name] && field.value() == value),
        "the field of the table"
    );
    let end = within(cx, stream, 1).await;
    assert!(matches!(end, Some(ResponseEvent::End(Ok(_)))), "{end:?}");
}

#[test]
fn an_oversized_head_ends_its_stream_and_leaves_the_table_right() {
    run(65_535, 0, false, |cx, rig| async move {
        let mut streams = rig.unanswered(&cx, 2).await;
        assert_eq!(locked(&rig.wire.0).header_list, Some(65_536), "as before");
        // An entry before the limit is reached, and one long after.
        let mut large = vec![0x88];
        large.extend(field(INDEXED, b'a', b'1', 3));
        large.extend(field(PLAIN, b'l', b'l', 100_000));
        large.extend(field(INDEXED, b'b', b'2', 3));
        send_section(&rig.wire, streams[0].id(), &large, false);
        let bytes = too_large(&cx, &mut streams[0]).await;
        assert_eq!(bytes, 42 + 2 * 36 + 100_033);

        send_section(&rig.wire, streams[1].id(), &[0x88, NEWEST], true);
        has_field(&cx, &mut streams[1], b'b', b"222").await;
        assert!(rig.conn.accepts_streams());
        // A new request on the connection, and the older entry.
        let mut next = rig.unanswered(&cx, 1).await;
        send_section(&rig.wire, next[0].id(), &[0x88, NEWEST + 1], true);
        has_field(&cx, &mut next[0], b'a', b"111").await;
    });
}

#[test]
fn a_list_is_taken_up_to_the_limit() {
    run(65_535, 0, false, |cx, rig| async move {
        let mut streams = rig.unanswered(&cx, 2).await;
        for (stream, over) in streams.iter_mut().zip([0, 1]) {
            let large = block(&[0x88], LIMIT - 75 + over);
            send_section(&rig.wire, stream.id(), &large, true);
            if over == 0 {
                has_field(&cx, stream, b'l', &vec![b'l'; LIMIT - 75]).await;
            } else {
                assert_eq!(too_large(&cx, stream).await, LIMIT + 1);
            }
        }
        assert!(rig.conn.accepts_streams());
    });
}

#[test]
fn oversized_trailers_end_their_stream() {
    run(65_535, 0, false, |cx, rig| async move {
        let mut streams = rig.unanswered(&cx, 2).await;
        send_section(&rig.wire, streams[0].id(), &[0x88], false);
        let head = within(&cx, &mut streams[0], 1).await;
        assert!(matches!(head, Some(ResponseEvent::Head(..))), "{head:?}");
        let mut trailers = field(PLAIN, b'l', b'l', 100_000);
        trailers.extend(field(INDEXED, b'a', b'1', 3));
        send_section(&rig.wire, streams[0].id(), &trailers, true);
        too_large(&cx, &mut streams[0]).await;
        send_section(&rig.wire, streams[1].id(), &[0x88, NEWEST], true);
        has_field(&cx, &mut streams[1], b'a', b"111").await;
    });
}

/// What the server still sends on that stream counts for the table too.
#[test]
fn an_oversized_informational_response_ends_its_stream() {
    run(65_535, 0, false, |cx, rig| async move {
        let mut streams = rig.unanswered(&cx, 2).await;
        let id = streams[0].id();
        send_section(&rig.wire, id, &block(b"\x08\x03103", 100_000), false);
        too_large(&cx, &mut streams[0]).await;
        let mut late = block(&[0x88], 100_000);
        late.extend(field(INDEXED, b'a', b'1', 3));
        send_section(&rig.wire, id, &late, true);
        send_section(&rig.wire, streams[1].id(), &[0x88, NEWEST], true);
        has_field(&cx, &mut streams[1], b'a', b"111").await;
    });
}

/// One byte for each 3,933 of the list: 200 of them are too much for teapot, and 300
/// more than it decodes.
#[test]
fn a_list_over_a_mebibyte_ends_the_connection() {
    for (count, connection_ends) in [(200, false), (300, true)] {
        run(65_535, 0, false, move |cx, rig| async move {
            let mut streams = rig.unanswered(&cx, 2).await;
            let mut large = vec![0x88];
            large.extend(field(INDEXED, b'a', b'1', 3900));
            large.resize(large.len() + count, NEWEST);
            assert_eq!(count * 3933 > 1024 * 1024, connection_ends);
            send_section(&rig.wire, streams[0].id(), &large, true);
            if connection_ends {
                for stream in &mut streams {
                    let end = within(&cx, stream, 1).await;
                    let ended = matches!(end, Some(ResponseEvent::End(Err(Failure::Unknown(_)))));
                    assert!(ended, "{end:?}");
                }
            } else {
                assert_eq!(
                    too_large(&cx, &mut streams[0]).await,
                    42 + (count + 1) * 3933
                );
            }
            assert_eq!(rig.conn.accepts_streams(), !connection_ends);
        });
    }
}

/// They count as errors of the server's streams: at most 100 a second.
#[test]
fn a_flood_of_oversized_lists_ends_the_connection() {
    run(65_535, 0, false, |cx, mut rig| async move {
        let large = block(&[0x88], LIMIT);
        for round in 0..2 {
            // One of them allows 100 requests.
            let dir = tempfile::tempdir().expect("tempdir");
            rig.admissions = Admissions::new(dir.path());
            let mut streams = rig.unanswered(&cx, 60).await;
            for stream in &streams {
                send_section(&rig.wire, stream.id(), &large, true);
            }
            let mut refused = 0;
            for stream in &mut streams {
                match within(&cx, stream, 1).await {
                    Some(ResponseEvent::End(Err(Failure::HeadersTooLarge { .. }))) => refused += 1,
                    Some(ResponseEvent::End(Err(Failure::Unknown(_)))) => {}
                    other => panic!("{other:?}"),
                }
            }
            assert_eq!(refused, [60, 40][round]);
            assert_eq!(rig.conn.accepts_streams(), round == 0);
        }
    });
}

/// The memory of this process, from the kernel.
fn resident() -> u64 {
    // skip-guard: this process, a measurement
    let statm = std::fs::read_to_string("/proc/self/statm").expect("statm");
    let pages = statm.split(' ').nth(1).expect("resident pages");
    pages.parse::<u64>().expect("a number") * 4096
}

/// cr-32zygt: what is refused is gone before the reset is written, for which a server
/// that does not read can make teapot wait 10 s. 80 lists of nearly 1 MiB, and 80 of
/// 52 KiB with an invalid name, whose frames were kept twice.
#[test]
fn servers_that_do_not_read_the_reset_hold_nothing() {
    for malformed in [true, false] {
        run(65_535, 0, false, move |cx, rig| async move {
            let mut large = vec![0x88];
            if malformed {
                for _ in 0..13 {
                    large.extend(field(PLAIN, b'l', b'l', 4000));
                }
                large.extend(field(PLAIN, b'L', b'l', 1));
            } else {
                large.extend(field(INDEXED, b'a', b'1', 3900));
                large.resize(large.len() + 264, NEWEST);
            }
            let mut rigs = Vec::new();
            for _ in 0..80 {
                let wire = Wire::new(0, false);
                // The server's own buffer is not part of what is measured.
                let mut input = VecDeque::from(vec![1; 64 * 1024]);
                input.clear();
                input.append(&mut locked(&wire.0).input);
                locked(&wire.0).input = input;
                let idle = Duration::from_secs(100);
                let limits = Limits::default();
                let conn = Connection::spawn(&cx, wire.clone(), limits, noon(), idle);
                locked(&wire.0).silent = true;
                let conn = conn.expect("owner");
                let (request, auth) = rig.admissions.request(&cx, "/x").await;
                let stream = conn.open(&cx, request, auth, idle, None).await;
                rigs.push((wire, stream.expect("open")));
            }
            settle(&cx).await;
            let before = resident();
            for (wire, stream) in &rigs {
                locked(&wire.0).deaf = true;
                send_section(wire, stream.id(), &large, false);
            }
            settle(&cx).await;
            let grown = resident().saturating_sub(before);
            println!("{malformed}: {} KiB more", grown >> 10);
            let waiting = rigs
                .iter()
                .filter(|(wire, _)| locked(&wire.0).unheard.is_some());
            assert_eq!(waiting.count(), 80, "each reset waits");
            // A frame's worth for each connection, for what reads and writes them.
            assert!(
                grown < if malformed { 3 * MIB } else { 20 * MIB },
                "{grown}"
            );
            for (wire, stream) in &mut rigs {
                let waker = {
                    let mut peer = locked(&wire.0);
                    peer.deaf = false;
                    peer.unheard.take()
                };
                waker.expect("a writer").wake();
                if malformed {
                    let end = within(&cx, stream, 1).await;
                    assert!(matches!(end, Some(ResponseEvent::End(Err(_)))), "{end:?}");
                } else {
                    too_large(&cx, stream).await;
                }
            }
        });
    }
}
