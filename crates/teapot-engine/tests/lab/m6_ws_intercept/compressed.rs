//! bn-3s5la: `permessage-deflate` through the production relay. The peers
//! compress and inflate with one stream a direction, as a browser and a
//! server do, so a message that goes on in the wrong state fails to inflate
//! or reads as something else.

use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress};
use teapot_engine::lua::events::WS_SKIPPED_TAG;
use teapot_engine::websocket::handshake::COMPRESSED_TAG;
use teapot_engine::websocket::relay::{
    CLOSED_REWRITE_TAG_PREFIX, CLOSED_UNREAD_TAG_PREFIX, CUT_SHORT, HOLD_SLACK, STOPPED_TAG_PREFIX,
    UNREAD_TAG_PREFIX,
};

use super::*;

const OFFER: &str = "permessage-deflate; client_max_window_bits";
pub(super) const TAKEOVER: &str = "permessage-deflate";
const FRESH: &str = "permessage-deflate; client_no_context_takeover; server_no_context_takeover";

/// One side's compressor: `message` is what goes in one message's frames.
struct Zip {
    stream: Compress,
    fresh: bool,
}

impl Zip {
    fn new(answer: &str) -> Self {
        Self {
            stream: Compress::new(Compression::default(), false),
            fresh: answer.contains("no_context_takeover"),
        }
    }

    fn message(&mut self, payload: &[u8]) -> Vec<u8> {
        if self.fresh {
            self.stream.reset();
        }
        let mut out = Vec::with_capacity(payload.len() + 1024);
        self.stream
            .compress_vec(payload, &mut out, FlushCompress::Sync)
            .expect("compress");
        assert!(out.ends_with(&[0, 0, 0xff, 0xff]));
        out.truncate(out.len() - 4);
        out
    }

    /// Masked, as the client sends it.
    fn client(&mut self, payload: &[u8]) -> Vec<u8> {
        rsv1(masked(true, 1, &self.message(payload)))
    }
}

fn rsv1(mut frame: Vec<u8>) -> Vec<u8> {
    frame[0] |= 0x40;
    frame
}

/// What a receiver makes of masked client frames: each data message
/// inflated in one stream, or as it is without RSV1.
fn received(mut wire: &[u8], fresh: bool) -> Vec<String> {
    let mut stream = Decompress::new(false);
    let mut out = Vec::new();
    while !wire.is_empty() {
        let compressed = wire[0] & 0x40 != 0;
        let mut plain = wire.to_vec();
        plain[0] &= !0x40;
        let (frame, used) = parse_frame(&plain).expect("valid").expect("whole");
        wire = &wire[used..];
        if frame.opcode >= 8 {
            continue;
        }
        let mut payload = frame.payload;
        if compressed {
            if fresh {
                stream.reset(false);
            }
            payload.extend_from_slice(&[0, 0, 0xff, 0xff]);
            let mut text = Vec::with_capacity(1 << 20);
            stream
                .decompress_vec(&payload, &mut text, FlushDecompress::Sync)
                .expect("the receiver can inflate it");
            payload = text;
        }
        out.push(String::from_utf8(payload).expect("text"));
    }
    out
}

/// Answers the upgrade with `answer` and `push`, then reads to the end.
fn quiet_origin(net: &VirtualNet, answer: &str, push: Vec<u8>) {
    let head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ACCEPT}\r\nSec-WebSocket-Extensions: {answer}\r\n\r\n"
    );
    let response = [head.into_bytes(), push].concat();
    net.peer(
        addr(ORIGIN),
        Peer::handler(move |_cx, conn| {
            let response = response.clone();
            async move {
                let mut stream = conn.stream;
                if read_head(&mut stream).await.is_none()
                    || stream.write_all(&response).await.is_err()
                {
                    return;
                }
                let _ = stream.read_to_end(&mut Vec::new()).await;
                let _ = stream.shutdown().await;
            }
        }),
    );
}

/// What reached the origin: its request head, and the bytes after it.
pub(super) fn at_origin(net: &VirtualNet) -> (String, Vec<u8>) {
    let all = net.handle(addr(ORIGIN)).connections()[0]
        .far
        .received
        .clone();
    let at = all.windows(4).position(|w| w == b"\r\n\r\n").expect("head") + 4;
    (
        String::from_utf8_lossy(&all[..at]).into_owned(),
        all[at..].to_vec(),
    )
}

async fn upgraded(net: &VirtualNet) -> NetStream {
    let mut stream = client(net);
    let request = String::from_utf8(upgrade())
        .expect("text")
        .replace("permessage-deflate", OFFER);
    stream.write_all(request.as_bytes()).await.expect("upgrade");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let byte = read_exact(&mut stream, 1).await;
        assert!(!byte.is_empty(), "no 101");
        head.extend(byte);
    }
    stream
}

pub(super) fn opts(store: &Store, intercept: &Intercept, lua: LuaEvents) -> Opts {
    Opts {
        sandbox: None,
        stages: None,
        message_cap: None,
        capture: Some(store.handle()),
        intercept: intercept.clone(),
        gate: None,
        lua,
    }
}

pub(super) fn no_rules() -> Intercept {
    intercept(&Section::default())
}

/// Sends `frames`, and reads until teapot closes or the origin has them.
fn send(seed: u64, net: &VirtualNet, opts: Opts, frames: Vec<Vec<u8>>) -> Vec<u8> {
    run(seed, net, opts, move |cx, net| async move {
        let mut stream = upgraded(&net).await;
        for frame in frames {
            if stream.write_all(&frame).await.is_err() {
                break;
            }
            sleep(cx.now(), Duration::from_millis(20)).await;
        }
        let _ = stream.shutdown().await;
        let mut back = Vec::new();
        let _ = stream.read_to_end(&mut back).await;
        back
    })
}

/// The flow's tags but the gate's: no pass is bound here.
pub(super) fn tags(store: &mut Store) -> Vec<String> {
    let mut tags = store.tags();
    tags.retain(|tag| tag != "unbound");
    tags
}

type Row = (Option<String>, Option<i64>, Option<Vec<u8>>, String);

fn rows(store: &mut Store) -> Vec<Row> {
    store.stop();
    let connection = open_read(&store.dir).expect("reader");
    let mut query = connection
        .prepare(
            "SELECT w.compression, w.wire_len, b.inline, w.provenance FROM ws_messages AS w \
             JOIN blobs AS b ON b.hash = w.payload_hash WHERE w.opcode = 'text' ORDER BY w.seq",
        )
        .expect("query");
    query
        .query_map((), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .expect("rows")
        .collect::<Result<_, _>>()
        .expect("rows")
}

fn inflated(wire: &[u8], text: &str) -> Row {
    (
        Some("inflated".to_owned()),
        Some(i64::try_from(wire.len()).expect("small")),
        Some(text.as_bytes().to_vec()),
        "relayed".to_owned(),
    )
}

/// The client's offer reaches the server as it was, every byte passes
/// unchanged both ways, and the store has the readable messages.
#[test]
fn an_untouched_compressed_connection_passes_byte_for_byte_and_is_readable() {
    let (mut up, mut down) = (Zip::new(TAKEOVER), Zip::new(TAKEOVER));
    let first = down.message(b"server says server says");
    let push = rsv1(encode_frame(true, 1, &first));
    let a = up.message(b"hello hello hello");
    let b = up.message(b"hello hello hello again");
    let frames = vec![
        rsv1(masked(false, 1, &a[..2])),
        masked(true, 9, b"ping"),
        masked(true, 0, &a[2..]),
        rsv1(masked(true, 1, &b)),
        masked(true, 1, b"plain"),
    ];
    let net = VirtualNet::new();
    quiet_origin(&net, TAKEOVER, push.clone());
    let mut store = Store::start();
    let options = opts(&store, &no_rules(), LuaEvents::off());
    let back = send(301, &net, options, frames.clone());
    assert_eq!(back, push);
    let (head, wire) = at_origin(&net);
    assert!(
        head.to_ascii_lowercase()
            .contains(&format!("sec-websocket-extensions: {OFFER}")),
        "{head}"
    );
    assert_eq!(wire, frames.concat());
    let mut got = rows(&mut store);
    got.sort();
    let mut expected = vec![
        inflated(&first, "server says server says"),
        inflated(&a, "hello hello hello"),
        inflated(&b, "hello hello hello again"),
        (
            Some("none".to_owned()),
            Some(5),
            Some(b"plain".to_vec()),
            "relayed".to_owned(),
        ),
    ];
    expected.sort();
    assert_eq!(got, expected);
    assert_eq!(tags(&mut store), Vec::<String>::new());
}

pub(super) const REWRITE: &str = "local t = require('teapot')\nt.on('websocket_message', function(flow)\n  if flow.message.text == 'drop this' then flow:drop() end\n  if flow.message.text == 'edit this' then flow.message.text = 'edited' end\nend)\n";

/// After an edit or a drop the messages behind it still mean what the
/// client sent, in every negotiated state.
#[test]
fn messages_after_an_edit_or_a_drop_still_inflate_to_what_was_sent() {
    let small = "permessage-deflate; client_max_window_bits=10";
    for (seed, answer) in [(302, TAKEOVER), (303, FRESH), (304, small)] {
        let host = ScriptHost::load(&[("rewrite", REWRITE)]);
        let mut up = Zip::new(answer);
        let sent = [
            "one this that",
            "edit this",
            "one this that and more",
            "drop this",
            "one this that and more still",
            "",
            "plain end",
        ];
        let mut frames: Vec<Vec<u8>> = sent[..5]
            .iter()
            .map(|text| up.client(text.as_bytes()))
            .collect();
        frames.push(masked(true, 1, b""));
        frames.push(masked(true, 1, sent[6].as_bytes()));
        let first = frames[0].clone();
        let third = frames[2].clone();
        let net = VirtualNet::new();
        quiet_origin(&net, answer, Vec::new());
        let store = Store::start();
        send(
            seed,
            &net,
            opts(&store, &no_rules(), lua_events(&host)),
            frames,
        );
        let (_, wire) = at_origin(&net);
        assert!(wire.starts_with(&first), "untouched until the edit");
        assert_eq!(
            received(&wire, answer == FRESH),
            [sent[0], "edited", sent[2], sent[4], "", sent[6]],
            "{answer}"
        );
        // Without takeover nothing refers back, so nothing is rewritten.
        let as_it_came = wire.windows(third.len()).any(|w| w == third);
        assert_eq!(as_it_came, answer == FRESH, "{answer}");
    }
}

/// An operator's edit goes uncompressed; the store has both payloads.
#[test]
fn an_operator_edit_and_a_forward_after_it_reach_a_receiver_that_inflates() {
    let mut up = Zip::new(TAKEOVER);
    let sent = [
        "first pause-free text",
        "pause and edit",
        "first pause and forward",
        "last text",
    ];
    let frames: Vec<Vec<u8>> = sent.iter().map(|text| up.client(text.as_bytes())).collect();
    let net = VirtualNet::new();
    quiet_origin(&net, TAKEOVER, Vec::new());
    let mut store = Store::start();
    let rules = intercept(&section(WebSocketDirection::ClientToServer, 8, 10));
    let mut only = section(WebSocketDirection::ClientToServer, 8, 10);
    only.websocket_rules[0].payload_contains = Some("pause and".to_owned());
    rules.replace(&only).expect("rules");
    let seen = rules.clone();
    run(
        305,
        &net,
        opts(&store, &rules, LuaEvents::off()),
        move |cx, net| async move {
            let mut stream = upgraded(&net).await;
            stream.write_all(&frames.concat()).await.expect("frames");
            let paused = wait_paused(&cx, &seen).await;
            assert_eq!(
                seen.queue()
                    .websocket_get(paused.id)
                    .expect("held")
                    .snapshot
                    .payload,
                b"pause and edit"
            );
            seen.websocket_edit(paused.id, b"by hand".to_vec())
                .expect("edit");
            sleep(cx.now(), Duration::from_millis(20)).await;
            let paused = wait_paused(&cx, &seen).await;
            seen.websocket_forward(paused.id).expect("forward");
            sleep(cx.now(), Duration::from_millis(20)).await;
            let _ = stream.shutdown().await;
            let _ = stream.read_to_end(&mut Vec::new()).await;
        },
    );
    assert_eq!(
        received(&at_origin(&net).1, false),
        [sent[0], "by hand", sent[2], sent[3]]
    );
    let stored = store.websocket();
    let edited = stored
        .iter()
        .find(|m| m.provenance == "edited")
        .expect("edited");
    assert_eq!(edited.sent, b"by hand");
    assert_eq!(edited.received.as_deref(), Some(&b"pause and edit"[..]));
}

/// An edit replaces the whole message, so it is refused for one of which only
/// the first part was kept: the operator never saw the rest. The message stays
/// paused, and forwarding it sends every byte.
#[test]
fn an_edit_of_a_message_that_was_not_kept_whole_is_refused() {
    let text = [&b"pause me"[..], &[b'a'; 2040]].concat();
    let frame = frame_of(WebSocketDirection::ClientToServer, 0x81, &text);
    let net = VirtualNet::new();
    quiet_origin(&net, TAKEOVER, Vec::new());
    let store = Store::start();
    let rules = rule_for_payload(WebSocketDirection::ClientToServer, "pause me");
    let seen = rules.clone();
    let options = Opts {
        message_cap: Some(1024),
        ..opts(&store, &rules, LuaEvents::off())
    };
    let sent = frame.clone();
    let (kept, edit, forward) = run(310, &net, options, move |cx, net| async move {
        let mut stream = upgraded(&net).await;
        stream.write_all(&sent).await.expect("frame");
        let paused = wait_paused(&cx, &seen).await;
        let edit = seen.websocket_edit(paused.id, b"by hand".to_vec());
        let forward = seen.websocket_forward(paused.id);
        sleep(cx.now(), Duration::from_millis(20)).await;
        let _ = stream.shutdown().await;
        let _ = stream.read_to_end(&mut Vec::new()).await;
        (paused.payload_len, edit, forward)
    });
    assert_eq!(kept, 1024);
    assert_eq!(at_origin(&net).1, frame, "every byte: {edit:?}");
    let refusal = edit.expect_err("refused").to_string();
    assert!(refusal.contains("first 1024 of 2048 bytes"), "{refusal}");
    forward.expect("still paused");
}

fn rule_on_text(contains: Option<&str>) -> Section {
    let mut section = section(WebSocketDirection::ClientToServer, 8, 10);
    section.websocket_rules[0].payload_contains = contains.map(str::to_owned);
    section
}

/// A client message that cannot be read, in the shapes that lead there.
fn unread_cases() -> [(&'static str, &'static str, Vec<Vec<u8>>); 3] {
    let good = Zip::new(TAKEOVER).client(b"good");
    let mut bomb = Compress::new(Compression::best(), false);
    let mut zeros = Vec::with_capacity(1 << 20);
    bomb.compress_vec(&vec![b' '; 70 << 20], &mut zeros, FlushCompress::Sync)
        .expect("bomb");
    [
        (
            "corrupt",
            TAKEOVER,
            vec![rsv1(masked(true, 1, &[0xff; 12])), good.clone()],
        ),
        (
            "too-large",
            TAKEOVER,
            vec![rsv1(masked(true, 1, &zeros)), good],
        ),
        (
            "invalid-answer",
            "x-unknown",
            vec![
                masked(true, 1, b"who knows"),
                masked(true, 1, b"what this is"),
            ],
        ),
    ]
}

/// With no hook and no rule on the direction, what cannot be read passes
/// unchanged, and the flow says so.
#[test]
fn an_unreadable_message_passes_and_is_tagged_when_nothing_covers_it() {
    for (seed, (reason, answer, frames)) in (310..).zip(unread_cases()) {
        let net = VirtualNet::new();
        quiet_origin(&net, answer, Vec::new());
        let mut store = Store::start();
        // A rule on the other direction does not count.
        let mut other = rule_on_text(None);
        other.websocket_rules[0].direction = WebSocketDirection::ServerToClient;
        let options = opts(&store, &intercept(&other), LuaEvents::off());
        send(seed, &net, options, frames.clone());
        assert!(at_origin(&net).1 == frames.concat(), "{reason}");
        let mut expected = vec![format!("{UNREAD_TAG_PREFIX}client_to_server:{reason}")];
        if reason == "invalid-answer" {
            expected.insert(0, COMPRESSED_TAG.to_owned());
        }
        assert_eq!(tags(&mut store), expected);
        let rows = rows(&mut store);
        assert_eq!(rows.len(), 2, "{reason}");
        assert_ne!(rows[1].0.as_deref(), Some("inflated"), "{reason}");
        assert!(rows.iter().all(|row| row.3 == "relayed"), "{reason}");
    }
}

/// With an intercept rule or a hook on it, the same message ends the
/// connection: none of it reaches the server, whatever the rule asks of the
/// payload.
#[test]
fn an_unreadable_message_a_rule_or_a_hook_covers_closes_the_connection() {
    let host = ScriptHost::load(&[("rewrite", REWRITE)]);
    for (n, (reason, answer, frames)) in (0..).zip(unread_cases()) {
        for (hooked, contains) in [(true, None), (false, None), (false, Some("never"))] {
            let net = VirtualNet::new();
            quiet_origin(&net, answer, Vec::new());
            let mut store = Store::start();
            let (rules, lua) = if hooked {
                (no_rules(), lua_events(&host))
            } else {
                (intercept(&rule_on_text(contains)), LuaEvents::off())
            };
            let options = opts(&store, &rules, lua);
            send(320 + n, &net, options, frames.clone());
            assert_eq!(at_origin(&net).1, b"", "{reason} {hooked}");
            let tags = tags(&mut store);
            let closed = format!("{CLOSED_UNREAD_TAG_PREFIX}client_to_server:{reason}");
            assert!(tags.contains(&closed), "{hooked}: {tags:?}");
            assert!(
                rows(&mut store).iter().all(|row| row.3 == "dropped"),
                "{reason} {hooked}: stored as not sent"
            );
        }
    }
}

/// A rule that starts to apply once reading has stopped counts from the
/// next message on.
#[test]
fn a_rule_added_after_reading_stopped_closes_at_the_next_message() {
    let net = VirtualNet::new();
    quiet_origin(&net, TAKEOVER, Vec::new());
    let mut store = Store::start();
    let rules = no_rules();
    let live = rules.clone();
    let bad = rsv1(masked(true, 1, &[0xff; 12]));
    let first = bad.clone();
    run(
        330,
        &net,
        opts(&store, &rules, LuaEvents::off()),
        move |cx, net| async move {
            let mut stream = upgraded(&net).await;
            stream.write_all(&bad).await.expect("first");
            sleep(cx.now(), Duration::from_millis(20)).await;
            live.replace(&rule_on_text(Some("secret"))).expect("rule");
            // Not compressed: it can be read, and does not match.
            stream
                .write_all(&masked(true, 1, b"plain"))
                .await
                .expect("plain");
            sleep(cx.now(), Duration::from_millis(20)).await;
            stream.write_all(&bad).await.expect("second");
            assert_eq!(read_exact(&mut stream, 1).await, b"");
        },
    );
    assert_eq!(
        at_origin(&net).1,
        [first, masked(true, 1, b"plain")].concat()
    );
    assert_eq!(
        tags(&mut store),
        [
            format!("{CLOSED_UNREAD_TAG_PREFIX}client_to_server:corrupt"),
            format!("{UNREAD_TAG_PREFIX}client_to_server:corrupt"),
        ]
    );
}

/// `payload_contains` only ever matches a text message, so a rule with it
/// does not cover an unreadable binary one, whatever its `opcode` says.
#[test]
fn a_payload_rule_for_both_opcodes_covers_an_unreadable_text_message_and_not_a_binary_one() {
    let mut section = rule_on_text(Some("secret"));
    section.websocket_rules[0].opcode = WebSocketOpcode::Both;
    for (seed, opcode, closes) in [(333, 2, false), (334, 1, true)] {
        let net = VirtualNet::new();
        quiet_origin(&net, TAKEOVER, Vec::new());
        let mut store = Store::start();
        let bad = rsv1(masked(true, opcode, &[0xff; 12]));
        let rules = intercept(&section);
        let frames = vec![bad.clone()];
        send(seed, &net, opts(&store, &rules, LuaEvents::off()), frames);
        let unread = format!("{UNREAD_TAG_PREFIX}client_to_server:corrupt");
        if closes {
            assert_eq!(at_origin(&net).1, b"", "opcode {opcode}");
            let closed = format!("{CLOSED_UNREAD_TAG_PREFIX}client_to_server:corrupt");
            assert_eq!(tags(&mut store), [closed, unread]);
        } else {
            assert_eq!(at_origin(&net).1, bad, "opcode {opcode}");
            assert_eq!(tags(&mut store), [unread]);
        }
    }
}

/// Behind an edit, a message that cannot be sent on ends the connection
/// rather than reach the server as something else.
#[test]
fn a_message_too_large_to_rewrite_closes_the_connection() {
    let host = ScriptHost::load(&[("rewrite", REWRITE)]);
    let mut up = Zip::new(TAKEOVER);
    // Over the lab's capture cap of 1 MiB, and small on the wire.
    let frames = vec![
        up.client(b"edit this"),
        up.client(&vec![b'x'; 2 << 20]),
        up.client(b"after"),
    ];
    let net = VirtualNet::new();
    quiet_origin(&net, TAKEOVER, Vec::new());
    let mut store = Store::start();
    send(
        331,
        &net,
        opts(&store, &no_rules(), lua_events(&host)),
        frames,
    );
    assert_eq!(received(&at_origin(&net).1, false), ["edited"]);
    let closed = format!("{CLOSED_REWRITE_TAG_PREFIX}client_to_server:too-large");
    assert!(store.tags().contains(&closed), "{:?}", store.tags());
}

/// The same for a hook: the script is reloaded with a hook that covers the
/// flow once reading has stopped, at a message that does not inflate or at
/// bytes that break the protocol (th-1tf78a), after which nothing is parsed.
#[test]
fn a_hook_that_covers_the_flow_after_reading_stopped_closes_at_the_next_message() {
    let closed = CLOSED_UNREAD_TAG_PREFIX;
    assert_eq!(
        covered_by_a_hook_after(332, rsv1(masked(true, 1, &[0xff; 12]))),
        [
            format!("{closed}client_to_server:corrupt"),
            format!("{UNREAD_TAG_PREFIX}client_to_server:corrupt"),
        ]
    );
    assert_eq!(
        covered_by_a_hook_after(333, headed(0xa1, masked(true, 1, b"secret"))),
        [
            format!("{STOPPED_TAG_PREFIX}client_to_server:reserved-bits"),
            format!("{closed}client_to_server:reserved-bits"),
        ]
    );
}

/// Sends `bad` twice, and loads a hook that covers the flow in between: only
/// the first goes on. Returns the flow's tags.
#[allow(
    clippy::used_underscore_binding,
    reason = "the script is rewritten in the host's own directory"
)]
fn covered_by_a_hook_after(seed: u64, bad: Vec<u8>) -> Vec<String> {
    let elsewhere = "local t = require('teapot')\nt.on('websocket_message', { filter = 'host:other.test' }, function(flow) end)\n";
    let host = ScriptHost::load(&[("cover", elsewhere)]);
    let script = host._tmp.path().join("scripts/cover.lua");
    let lua = Arc::clone(&host.lua);
    let net = VirtualNet::new();
    quiet_origin(&net, TAKEOVER, Vec::new());
    let mut store = Store::start();
    let first = bad.clone();
    run(
        seed,
        &net,
        opts(&store, &no_rules(), lua_events(&host)),
        move |cx, net| async move {
            let mut stream = upgraded(&net).await;
            stream.write_all(&bad).await.expect("first");
            sleep(cx.now(), Duration::from_millis(20)).await;
            std::fs::write(&script, elsewhere.replace("other.test", "192.0.2.10")).expect("script");
            // On a thread of its own: the reload needs a real runtime.
            std::thread::spawn(move || {
                crate::script_host::on_runtime(async |cx| {
                    lua.reload_scripts(cx, None).await.expect("reload");
                });
            })
            .join()
            .expect("reloaded");
            stream.write_all(&bad).await.expect("second");
            assert_eq!(read_exact(&mut stream, 1).await, b"");
        },
    );
    assert_eq!(at_origin(&net).1, first);
    tags(&mut store)
}

/// `frame` with another first byte.
fn headed(first: u8, mut frame: Vec<u8>) -> Vec<u8> {
    frame[0] = first;
    frame
}

/// A frame of `direction`'s sender.
pub(super) fn frame_of(direction: WebSocketDirection, first: u8, payload: &[u8]) -> Vec<u8> {
    headed(
        first,
        if direction == WebSocketDirection::ClientToServer {
            masked(true, 1, payload)
        } else {
            encode_frame(true, 1, payload)
        },
    )
}

/// A rule on text messages that contain `payload`.
pub(super) fn rule_for_payload(direction: WebSocketDirection, payload: &str) -> Intercept {
    let mut section = section(direction, 8, 10);
    section.websocket_rules[0].payload_contains = Some(payload.to_owned());
    intercept(&section)
}

pub(super) fn rule_for(direction: WebSocketDirection, host: &str) -> Intercept {
    let mut section = section(direction, 8, 10);
    section.websocket_rules[0].payload_contains = None;
    section.websocket_rules[0].filter = Some(format!("host:{host}"));
    intercept(&section)
}

/// Sends `pieces`, each a write of its own, in `direction`. Returns what
/// came out on the other side.
pub(super) fn through(
    seed: u64,
    options: Opts,
    answer: &str,
    direction: WebSocketDirection,
    pieces: Vec<Vec<u8>>,
) -> Vec<u8> {
    let net = VirtualNet::new();
    if direction == WebSocketDirection::ClientToServer {
        quiet_origin(&net, answer, Vec::new());
        send(seed, &net, options, pieces);
        return at_origin(&net).1;
    }
    let head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ACCEPT}\r\nSec-WebSocket-Extensions: {answer}\r\n\r\n"
    );
    net.peer(
        addr(ORIGIN),
        Peer::handler(move |cx, conn| {
            let (head, pieces) = (head.clone(), pieces.clone());
            async move {
                let mut stream = conn.stream;
                if read_head(&mut stream).await.is_none()
                    || stream.write_all(head.as_bytes()).await.is_err()
                {
                    return;
                }
                for piece in pieces {
                    sleep(cx.now(), Duration::from_millis(20)).await;
                    if stream.write_all(&piece).await.is_err() {
                        return;
                    }
                }
                let _ = stream.shutdown().await;
                let _ = stream.read_to_end(&mut Vec::new()).await;
            }
        }),
    );
    run(seed, &net, options, move |_cx, net| async move {
        let mut stream = upgraded(&net).await;
        let mut back = Vec::new();
        let _ = stream.read_to_end(&mut back).await;
        back
    })
}

pub(super) const BOTH_WAYS: [(WebSocketDirection, &str); 2] = [
    (WebSocketDirection::ClientToServer, "client_to_server"),
    (WebSocketDirection::ServerToClient, "server_to_client"),
];

/// th-1tf78a: bytes that break the protocol, after an answer that names an
/// extension teapot had stripped or one it follows. A peer may read them its
/// own way, so where a rule or a hook covers the direction none of them get
/// there; with neither they pass, tagged.
#[test]
fn bytes_that_break_the_protocol_pass_only_where_nothing_covers_them() {
    let hooks = ScriptHost::load(&[("rewrite", REWRITE)]);
    let mut seed = 400;
    for (direction, way) in BOTH_WAYS {
        let other = BOTH_WAYS
            .map(|(d, _)| d)
            .into_iter()
            .find(|d| *d != direction);
        let other = other.expect("the other way");
        for (first, code) in [
            (0xa1, "reserved-bits"),
            (0x91, "reserved-bits"),
            (0x83, "unknown-opcode"),
        ] {
            let whole = frame_of(direction, first, b"secret");
            let fragments = [
                frame_of(direction, first & 0x7f, b"sec"),
                frame_of(direction, 0x80, b"ret"),
            ];
            let bytes = whole.iter().map(|byte| vec![*byte]).collect();
            for pieces in [vec![whole], fragments.to_vec(), bytes] {
                for (what, answer, rules, lua, closes) in [
                    (
                        "rule",
                        "x-rsv2",
                        rule_for(direction, "192.0.2.10"),
                        LuaEvents::off(),
                        true,
                    ),
                    (
                        "rule",
                        TAKEOVER,
                        rule_for(direction, "192.0.2.10"),
                        LuaEvents::off(),
                        true,
                    ),
                    ("hook", "x-rsv2", no_rules(), lua_events(&hooks), true),
                    ("neither", "x-rsv2", no_rules(), LuaEvents::off(), false),
                    (
                        "other way",
                        "x-rsv2",
                        rule_for(other, "192.0.2.10"),
                        LuaEvents::off(),
                        false,
                    ),
                    (
                        "other host",
                        "x-rsv2",
                        rule_for(direction, "other.test"),
                        LuaEvents::off(),
                        false,
                    ),
                ] {
                    // Each case starts a store: what only varies the cover
                    // runs for one shape of the bytes.
                    let varies_cover = answer == TAKEOVER || what.starts_with("other");
                    if varies_cover && (first != 0xa1 || pieces.len() != 1) {
                        continue;
                    }
                    seed += 1;
                    let case = format!("{way} {first:#x} {what} {answer} in {}", pieces.len());
                    let mut store = Store::start();
                    let options = opts(&store, &rules, lua);
                    let got = through(seed, options, answer, direction, pieces.clone());
                    let sent = if closes { Vec::new() } else { pieces.concat() };
                    assert_eq!(got, sent, "{case}");
                    let mut tags = tags(&mut store);
                    tags.retain(|tag| tag != COMPRESSED_TAG);
                    tags.sort();
                    let mut expected = vec![format!("{STOPPED_TAG_PREFIX}{way}:{code}")];
                    if closes {
                        expected.push(format!("{CLOSED_UNREAD_TAG_PREFIX}{way}:{code}"));
                    }
                    assert_eq!(tags, expected, "{case}");
                }
            }
        }
    }
}

/// A rule that starts to apply once the direction has stopped counts from
/// the next bytes on.
#[test]
fn a_rule_added_after_the_protocol_was_broken_closes_at_the_next_bytes() {
    let net = VirtualNet::new();
    quiet_origin(&net, "x-rsv2", Vec::new());
    let mut store = Store::start();
    let rules = no_rules();
    let live = rules.clone();
    let bad = headed(0xa1, masked(true, 1, b"secret"));
    let passed = [bad.clone(), masked(true, 1, b"still raw")].concat();
    let options = opts(&store, &rules, LuaEvents::off());
    run(500, &net, options, move |cx, net| async move {
        let mut stream = upgraded(&net).await;
        stream.write_all(&bad).await.expect("first");
        sleep(cx.now(), Duration::from_millis(20)).await;
        let raw = masked(true, 1, b"still raw");
        stream.write_all(&raw).await.expect("second");
        sleep(cx.now(), Duration::from_millis(20)).await;
        live.replace(&rule_on_text(Some("never"))).expect("rule");
        stream.write_all(&raw).await.expect("third");
        assert_eq!(read_exact(&mut stream, 1).await, b"");
    });
    assert_eq!(at_origin(&net).1, passed);
    let closed = format!("{CLOSED_UNREAD_TAG_PREFIX}client_to_server:reserved-bits");
    assert!(tags(&mut store).contains(&closed));
}

/// What a sloppy peer sends after its Close is dropped where a rule covers
/// it, and the connection ends as it would have: the Close goes on, also one
/// inside a message that never ends. With no rule everything passes.
#[test]
fn bytes_after_a_close_never_close_the_connection_and_are_dropped_where_covered() {
    for (n, (direction, way)) in (0..).zip(BOTH_WAYS) {
        let hi = frame_of(direction, 0x81, b"hi");
        let close = frame_of(direction, 0x88, &[3, 232]);
        let late = frame_of(direction, 0x81, b"late");
        let open = frame_of(direction, 0x01, b"never ends");
        for (sent, kept) in [
            (
                vec![[hi.clone(), close.clone(), late.clone()].concat()],
                [hi.clone(), close.clone()].concat(),
            ),
            (
                vec![hi.clone(), close.clone(), late.clone(), late.clone()],
                [hi, close.clone()].concat(),
            ),
            (vec![[open, close.clone(), late].concat()], close),
        ] {
            for covered in [true, false] {
                let mut store = Store::start();
                let rules = if covered {
                    let mut section = section(direction, 8, 10);
                    section.websocket_rules[0].payload_contains = Some("never".to_owned());
                    intercept(&section)
                } else {
                    no_rules()
                };
                let options = opts(&store, &rules, LuaEvents::off());
                let got = through(510 + n, options, TAKEOVER, direction, sent.clone());
                let expected = if covered { kept.clone() } else { sent.concat() };
                assert_eq!(got, expected, "{way} {covered}");
                assert_eq!(
                    tags(&mut store),
                    [format!("{STOPPED_TAG_PREFIX}{way}:frame-after-close")]
                );
            }
        }
    }
}

/// Sends `pieces` in `direction`, each a write of its own, and adds a rule on
/// every text message before the piece at `add`. Returns what came out on the
/// other side.
fn with_a_rule_added(
    seed: u64,
    store: &Store,
    direction: WebSocketDirection,
    pieces: Vec<Vec<u8>>,
    add: Option<usize>,
) -> Vec<u8> {
    let mut rule = section(direction, 8, 10);
    rule.websocket_rules[0].payload_contains = None;
    let rule = add.map(|at| (at, rule));
    with_rule_at(seed, store, LuaEvents::off(), direction, pieces, rule)
}

/// Sends `pieces` in `direction`, each a write of its own, and puts the rule
/// in place before the piece it names. Returns what came out on the other
/// side.
fn with_rule_at(
    seed: u64,
    store: &Store,
    lua: LuaEvents,
    direction: WebSocketDirection,
    pieces: Vec<Vec<u8>>,
    rule: Option<(usize, Section)>,
) -> Vec<u8> {
    let rules = no_rules();
    let live = rules.clone();
    let options = opts(store, &rules, lua);
    let act = move |n: usize, _: usize| {
        if let Some((at, section)) = &rule
            && *at == n
        {
            live.replace(section).expect("rule");
        }
    };
    acting(seed, options, direction, pieces, Arc::new(act))
}

/// What is done before each piece: its number, and how many bytes have come
/// out on the other side.
pub(super) type Act = Arc<dyn Fn(usize, usize) + Send + Sync>;

/// Sends `pieces` in `direction`, each a write of its own, with `act` before
/// each. Returns what came out on the other side.
pub(super) fn acting(
    seed: u64,
    options: Opts,
    direction: WebSocketDirection,
    pieces: Vec<Vec<u8>>,
    act: Act,
) -> Vec<u8> {
    let net = VirtualNet::new();
    let to_client = Arc::new(AtomicUsize::new(0));
    let (origin, counted) = (net.clone(), Arc::clone(&to_client));
    let feed = move |cx: Cx, mut stream: NetStream| {
        let (act, pieces) = (Arc::clone(&act), pieces.clone());
        let (origin, counted) = (origin.clone(), Arc::clone(&counted));
        async move {
            for (n, piece) in pieces.iter().enumerate() {
                let arrived = if direction == WebSocketDirection::ClientToServer {
                    at_origin(&origin).1.len()
                } else {
                    counted.load(Ordering::SeqCst)
                };
                act(n, arrived);
                stream.write_all(piece).await.expect("piece");
                sleep(cx.now(), Duration::from_millis(20)).await;
            }
            let _ = stream.shutdown().await;
            let _ = stream.read_to_end(&mut Vec::new()).await;
        }
    };
    if direction == WebSocketDirection::ClientToServer {
        quiet_origin(&net, TAKEOVER, Vec::new());
        run(seed, &net, options, move |cx, net| async move {
            let stream = upgraded(&net).await;
            feed(cx, stream).await;
        });
        return at_origin(&net).1;
    }
    let head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ACCEPT}\r\nSec-WebSocket-Extensions: {TAKEOVER}\r\n\r\n"
    );
    net.peer(
        addr(ORIGIN),
        Peer::handler(move |cx, conn| {
            let (head, feed) = (head.clone(), feed.clone());
            async move {
                let mut stream = conn.stream;
                if read_head(&mut stream).await.is_some()
                    && stream.write_all(head.as_bytes()).await.is_ok()
                {
                    feed(cx, stream).await;
                }
            }
        }),
    );
    run(seed, &net, options, move |_cx, net| async move {
        let mut stream = upgraded(&net).await;
        let mut back = Vec::new();
        let mut chunk = [0_u8; 4096];
        while let Ok(n @ 1..) = stream.read(&mut chunk).await {
            back.extend_from_slice(&chunk[..n]);
            to_client.store(back.len(), Ordering::SeqCst);
        }
        back
    })
}

/// th-1tf78a: a rule that comes after the Close keeps every byte from passing
/// that arrives after the rule, also when it comes inside a frame's header.
/// Without a rule all of it passes.
#[test]
fn a_rule_added_after_a_close_drops_what_follows() {
    let mut seed = 520;
    for (direction, way) in BOTH_WAYS {
        let close = frame_of(direction, 0x88, &[3, 232]);
        let late = frame_of(direction, 0x81, b"late");
        let empty = frame_of(direction, 0x81, b"");
        let bytes = |frame: &[u8]| frame.iter().map(|byte| vec![*byte]).collect::<Vec<_>>();
        let split = [bytes(&empty), bytes(&late)].concat();
        for (what, after) in [
            ("whole", vec![late.clone(), late]),
            ("one byte at a time", split),
            ("one byte", vec![vec![0x81]]),
        ] {
            // Before the first byte, after one, after some, and never.
            for passed in [Some(0), Some(1), Some(3), None] {
                if passed.is_some_and(|n| n >= after.len()) {
                    continue;
                }
                seed += 1;
                let pieces = [vec![close.clone()], after.clone()].concat();
                let expected = pieces[..passed.map_or(pieces.len(), |n| n + 1)].concat();
                let mut store = Store::start();
                let add = passed.map(|n| n + 1);
                let got = with_a_rule_added(seed, &store, direction, pieces, add);
                assert_eq!(got, expected, "{way}: {what}, a rule after {passed:?}");
                assert_eq!(
                    tags(&mut store),
                    [format!("{STOPPED_TAG_PREFIX}{way}:frame-after-close")],
                    "{way}: {what}, a rule after {passed:?}"
                );
            }
        }
    }
}

/// All of `frame` but its last byte.
fn short(mut frame: Vec<u8>) -> Vec<u8> {
    frame.pop();
    frame
}

/// th-1tf78a: a sender that ends its stream inside a frame or a message. A
/// peer may take what came for a message, so where a rule or a hook covers it
/// only the control frames inside it get there; else all of it does.
#[test]
#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn what_a_sender_never_finished_passes_only_where_nothing_covers_it() {
    let hooks = ScriptHost::load(&[("rewrite", REWRITE)]);
    let mut seed = 600;
    for (direction, way) in BOTH_WAYS {
        let other = BOTH_WAYS[usize::from(way == "client_to_server")].0;
        let whole = frame_of(direction, 0x81, b"whole");
        let first = frame_of(direction, 0x01, b"sec");
        let ping = frame_of(direction, 0x89, b"p");
        let zipped = Zip::new(TAKEOVER).message(b"secret secret secret");
        // What is sent, what of it goes on where it is covered, and whether a
        // data message was open.
        for (what, pieces, kept, open) in [
            (
                "declares more than comes",
                vec![[whole.clone(), short(frame_of(direction, 0x81, b"secret!"))].concat()],
                whole.clone(),
                true,
            ),
            (
                "no FIN",
                vec![
                    first.clone(),
                    ping.clone(),
                    frame_of(direction, 0x00, b"ret"),
                ],
                ping.clone(),
                true,
            ),
            (
                "a ping cut inside a message",
                vec![first, ping.clone(), short(ping.clone())],
                ping.clone(),
                true,
            ),
            (
                "compressed",
                vec![short(frame_of(direction, 0xc1, &zipped))],
                Vec::new(),
                true,
            ),
            (
                "a ping cut",
                vec![whole.clone(), short(ping)],
                whole.clone(),
                false,
            ),
            ("one byte", vec![whole.clone(), vec![0x81]], whole, false),
        ] {
            for (cover, rules, lua, covered) in [
                (
                    "rule",
                    rule_for_payload(direction, "never"),
                    LuaEvents::off(),
                    true,
                ),
                ("hook", no_rules(), lua_events(&hooks), true),
                ("neither", no_rules(), LuaEvents::off(), false),
                (
                    "other way",
                    rule_for_payload(other, "never"),
                    LuaEvents::off(),
                    false,
                ),
            ] {
                seed += 1;
                let case = format!("{way}: {what}, {cover}");
                let mut store = Store::start();
                let options = opts(&store, &rules, lua);
                let got = through(seed, options, TAKEOVER, direction, pieces.clone());
                let expected = if covered {
                    kept.clone()
                } else {
                    pieces.concat()
                };
                assert_eq!(got, expected, "{case}");
                let mut tags = tags(&mut store);
                tags.retain(|tag| tag.starts_with("websocket-"));
                let tag = format!("{UNREAD_TAG_PREFIX}{way}:{CUT_SHORT}");
                let expected = if covered && open {
                    vec![tag]
                } else {
                    Vec::new()
                };
                assert_eq!(tags, expected, "{case}");
                let unfinished: Vec<_> = store
                    .websocket()
                    .into_iter()
                    .filter(|m| m.opcode == "text" && m.completeness == "interrupted")
                    .map(|m| m.provenance)
                    .collect();
                let expected = match (open, covered) {
                    (true, true) => vec!["dropped"],
                    (true, false) => vec!["relayed"],
                    _ => Vec::new(),
                };
                assert_eq!(unfinished, expected, "{case}");
            }
        }
    }
}

/// The relay's own end, here the idle timeout, writes nothing that is held,
/// and the store says so.
#[test]
fn an_idle_timeout_inside_a_covered_message_sends_nothing_of_it() {
    let net = VirtualNet::new();
    quiet_origin(&net, TAKEOVER, Vec::new());
    let mut store = Store::start();
    let options = opts(
        &store,
        &rule_for_payload(BOTH_WAYS[0].0, "never"),
        LuaEvents::off(),
    );
    run(700, &net, options, |_cx, net| async move {
        let mut stream = upgraded(&net).await;
        let bad = short(masked(true, 1, b"secret!"));
        stream.write_all(&bad).await.expect("sent");
        assert_eq!(read_exact(&mut stream, 1).await, b"", "closed");
    });
    assert_eq!(at_origin(&net).1, b"");
    let rows = store.websocket();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].sent, b"secret");
    assert_eq!(rows[0].completeness, "interrupted");
    assert_eq!(rows[0].provenance, "dropped");
}

/// Bytes that do not compress.
fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_u32;
    std::iter::repeat_with(|| {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        state.to_le_bytes()[0]
    })
    .take(len)
    .collect()
}

/// Sends `pieces` in `direction`, and after each notes how much came out on
/// the other side. Returns that, and all that came out.
fn trickle(
    seed: u64,
    options: Opts,
    answer: &str,
    direction: WebSocketDirection,
    pieces: Vec<Vec<u8>>,
) -> (Vec<usize>, Vec<u8>) {
    let net = VirtualNet::new();
    let pause = Duration::from_millis(20);
    if direction == WebSocketDirection::ClientToServer {
        quiet_origin(&net, answer, Vec::new());
        let arrived = run(seed, &net, options, move |cx, net| async move {
            let mut stream = upgraded(&net).await;
            let mut arrived = Vec::new();
            for piece in pieces {
                stream.write_all(&piece).await.expect("sent");
                sleep(cx.now(), pause).await;
                arrived.push(at_origin(&net).1.len());
            }
            let _ = stream.shutdown().await;
            let _ = stream.read_to_end(&mut Vec::new()).await;
            arrived
        });
        return (arrived, at_origin(&net).1);
    }
    let head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ACCEPT}\r\nSec-WebSocket-Extensions: {answer}\r\n\r\n"
    );
    let got = Arc::new(std::sync::Mutex::new(Vec::new()));
    let arrived = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (at_client, noted) = (Arc::clone(&got), Arc::clone(&arrived));
    net.peer(
        addr(ORIGIN),
        Peer::handler(move |cx, conn| {
            let (head, pieces) = (head.clone(), pieces.clone());
            let (at_client, noted) = (Arc::clone(&at_client), Arc::clone(&noted));
            async move {
                let mut stream = conn.stream;
                if read_head(&mut stream).await.is_none()
                    || stream.write_all(head.as_bytes()).await.is_err()
                {
                    return;
                }
                for piece in pieces {
                    if stream.write_all(&piece).await.is_err() {
                        return;
                    }
                    sleep(cx.now(), pause).await;
                    let len = at_client.lock().expect("lock").len();
                    noted.lock().expect("lock").push(len);
                }
                let _ = stream.shutdown().await;
                let _ = stream.read_to_end(&mut Vec::new()).await;
            }
        }),
    );
    let sink = Arc::clone(&got);
    run(seed, &net, options, move |_cx, net| async move {
        let mut stream = upgraded(&net).await;
        let mut buf = vec![0; 64 * 1024];
        while let Ok(n) = stream.read(&mut buf).await {
            if n == 0 {
                break;
            }
            sink.lock().expect("lock").extend_from_slice(&buf[..n]);
        }
    });
    let arrived = arrived.lock().expect("lock").clone();
    let got = got.lock().expect("lock").clone();
    (arrived, got)
}

/// One frame longer than teapot may hold goes on as it comes, like a message
/// in fragments of that length: however much a peer declares and sends,
/// teapot keeps no more than the limit and one read. The message after it is
/// judged again.
#[test]
#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn a_single_frame_over_the_hold_limit_goes_on_before_it_is_complete() {
    const CAP: u64 = 1024;
    const PIECE: usize = 8 * 1024;
    let most = usize::try_from(CAP + HOLD_SLACK).expect("small") + 2 * 16 * 1024;
    let hooks = ScriptHost::load(&[("rewrite", REWRITE)]);
    let mut seed = 800;
    for (direction, way) in BOTH_WAYS {
        for compressed in [false, true] {
            let payload = noise(300 * 1024);
            let mut zip = Zip::new(FRESH);
            let long = if compressed {
                frame_of(direction, 0xc1, &zip.message(&payload))
            } else {
                frame_of(direction, 0x81, &payload)
            };
            for fragments in [false, true] {
                // The first as one frame, or with FIN in an empty second one
                // and a ping between.
                let long = if fragments {
                    let mut first = long.clone();
                    first[0] &= 0x7f;
                    [
                        first,
                        frame_of(direction, 0x89, b"p"),
                        frame_of(direction, 0x80, b""),
                    ]
                    .concat()
                } else {
                    long.clone()
                };
                let after = frame_of(direction, 0x81, b"edit this");
                for (cover, rules, lua) in [
                    ("hook", no_rules(), lua_events(&hooks)),
                    (
                        "rule",
                        rule_for_payload(direction, "edit"),
                        LuaEvents::off(),
                    ),
                    // Matches the start of the long message, which is kept,
                    // but its first bytes have gone: it must not be paused.
                    (
                        "rule on all",
                        rule_for(direction, "192.0.2.10"),
                        LuaEvents::off(),
                    ),
                ] {
                    seed += 1;
                    let case = format!("{way} {cover} {compressed} {fragments}");
                    let mut store = Store::start();
                    let options = Opts {
                        message_cap: Some(CAP),
                        ..opts(&store, &rules, lua)
                    };
                    let mut pieces: Vec<Vec<u8>> = long.chunks(PIECE).map(<[u8]>::to_vec).collect();
                    pieces.push(after.clone());
                    let sent: Vec<usize> = pieces
                        .iter()
                        .scan(0, |sum, piece| {
                            *sum += piece.len();
                            Some(*sum)
                        })
                        .collect();
                    let (arrived, got) = trickle(seed, options, FRESH, direction, pieces);
                    for (sent, arrived) in sent.iter().zip(&arrived) {
                        assert!(sent - arrived <= most, "{case}: {arrived} of {sent}");
                    }
                    assert!(got.starts_with(&long), "{case}: the long one is unchanged");
                    let last = &got[long.len()..];
                    let tags = tags(&mut store);
                    // bn-3dgxq: each only where that is what covers it.
                    assert_eq!(
                        tags.iter().any(|t| t == WS_SKIPPED_TAG),
                        cover == "hook",
                        "{case}: {tags:?}"
                    );
                    assert_eq!(
                        tags.iter().any(|t| t == BYTE_BUDGET_TAG),
                        cover != "hook",
                        "{case}: {tags:?}"
                    );
                    if cover == "hook" {
                        assert_ne!(last, after, "{case}: the hook edits the next one");
                    } else {
                        assert_eq!(last, after, "{case}");
                        // The rule held the short one, and only that.
                        let paused = tags.iter().filter(|t| *t == "intercept-ws:pause").count();
                        assert_eq!(paused, 1, "{case}: {tags:?}");
                    }
                    let texts: Vec<_> = store
                        .websocket()
                        .into_iter()
                        .filter(|m| m.opcode == "text")
                        .map(|m| (m.completeness, m.sent.len()))
                        .collect();
                    assert_eq!(texts.len(), 2, "{case}");
                    assert_eq!(texts[0], ("truncated".to_owned(), 1024), "{case}");
                }
            }
        }
    }
}

/// After an edit a compressed frame over the limit cannot go on as it came:
/// the connection closes while the frame is still coming, as it does for a
/// message in fragments.
#[test]
fn an_unfinished_frame_over_the_limit_closes_a_rewriting_direction() {
    let hooks = ScriptHost::load(&[("rewrite", REWRITE)]);
    for (seed, (direction, way)) in (900..).zip(BOTH_WAYS) {
        let mut zip = Zip::new(TAKEOVER);
        let edited = frame_of(direction, 0xc1, &zip.message(b"edit this"));
        let mut long = frame_of(direction, 0xc1, &zip.message(&noise(300 * 1024)));
        long.truncate(200 * 1024);
        let mut pieces = vec![edited];
        pieces.extend(long.chunks(8 * 1024).map(<[u8]>::to_vec));
        let mut store = Store::start();
        let options = Opts {
            message_cap: Some(1024),
            ..opts(&store, &no_rules(), lua_events(&hooks))
        };
        let got = through(seed, options, TAKEOVER, direction, pieces);
        assert!(got.len() < 64, "{way}: only the edited one: {}", got.len());
        let tags = tags(&mut store);
        let closed = format!("{CLOSED_REWRITE_TAG_PREFIX}{way}:too-large");
        assert!(tags.contains(&closed), "{way}: {tags:?}");
        let cut = format!("{UNREAD_TAG_PREFIX}{way}:{CUT_SHORT}");
        assert!(!tags.contains(&cut), "{way}: {tags:?}");
    }
}

/// bn-3flm1: a rule that drops the text messages with `secret` in them. It
/// drops, since a pause that times out would send a held message on after all.
fn drop_secrets(direction: WebSocketDirection) -> Section {
    let mut section = section(direction, 8, 10);
    section.on_timeout = OnTimeout::Drop;
    section.websocket_rules[0].payload_contains = Some("secret".to_owned());
    section
}

/// What a receiver of `direction` reads: each message's opcode and payload,
/// inflated in one stream. Panics when it is not whole frames that keep the
/// protocol.
pub(super) fn read_by_receiver(
    direction: WebSocketDirection,
    wire: &[u8],
) -> Vec<(WsOpcode, Vec<u8>)> {
    use teapot_core::flow::Completeness;
    use teapot_engine::websocket::deflate::Direction;
    use teapot_engine::websocket::frames::{Observed, Observer, Reading};
    let way = if direction == WebSocketDirection::ClientToServer {
        WsDirection::ClientToServer
    } else {
        WsDirection::ServerToClient
    };
    let reading = Reading::Deflate(Direction {
        takeover: true,
        window_bits: 15,
    });
    let mut observer = Observer::new(way, 1 << 20, reading).track();
    let mut seen = Vec::new();
    observer.feed(wire, &mut seen);
    let whole = observer.take_spans().last().map_or(0, |span| span.end);
    assert_eq!(whole, wire.len() as u64, "a frame is cut: {wire:02x?}");
    observer.finish(&mut seen);
    seen.into_iter()
        .map(|observed| match observed {
            Observed::Message(m)
                if m.unreadable.is_none() && m.completeness == Completeness::Complete =>
            {
                (m.opcode, m.payload)
            }
            other => panic!("{other:?} in {wire:02x?}"),
        })
        .collect()
}

/// bn-3flm1: a rule added to an open connection holds every message that
/// begins after it, wherever the reads end. Each read here ends `short` bytes
/// before the end of a message. Before, only `short` 0 held anything. With a
/// hook teapot holds from the start, so the rule judges the message under way
/// too.
#[test]
fn a_rule_added_later_holds_the_next_message_wherever_reads_end() {
    let hooks = ScriptHost::load(&[("rewrite", REWRITE)]);
    let mut seed = 9000;
    for (direction, way) in BOTH_WAYS {
        for compressed in [false, true] {
            let mut zip = Zip::new(TAKEOVER);
            let texts: Vec<String> = (0..8)
                .map(|n| {
                    if n % 3 == 2 {
                        format!("open {n}")
                    } else {
                        format!("secret {n}")
                    }
                })
                .collect();
            let frames: Vec<Vec<u8>> = texts
                .iter()
                .map(|text| {
                    if compressed {
                        frame_of(direction, 0xc1, &zip.message(text.as_bytes()))
                    } else {
                        frame_of(direction, 0x81, text.as_bytes())
                    }
                })
                .collect();
            let all = frames.concat();
            let shortest = frames.iter().map(Vec::len).min().expect("frames");
            for short in 0..shortest {
                for hook in [false, true] {
                    if hook && short > 1 {
                        continue;
                    }
                    let (mut pieces, mut from, mut end) = (Vec::new(), 0, 0);
                    for frame in &frames {
                        end += frame.len();
                        pieces.push(all[from..end - short].to_vec());
                        from = end - short;
                    }
                    pieces.push(all[from..].to_vec());
                    pieces.retain(|piece| !piece.is_empty());
                    seed += 1;
                    let case = format!("{way} compressed={compressed} short={short} hook={hook}");
                    let mut store = Store::start();
                    let lua = if hook {
                        lua_events(&hooks)
                    } else {
                        LuaEvents::off()
                    };
                    let rule = Some((1, drop_secrets(direction)));
                    let got = with_rule_at(seed, &store, lua, direction, pieces, rule);
                    // The first one was under way, or whole, as the rule came.
                    let held = hook && short > 0;
                    let passes = |n: usize| (n == 0 && !held) || n % 3 == 2;
                    let expected: Vec<_> = texts
                        .iter()
                        .enumerate()
                        .filter(|(n, _)| passes(*n))
                        .map(|(_, text)| (WsOpcode::Text, text.clone().into_bytes()))
                        .collect();
                    assert_eq!(read_by_receiver(direction, &got), expected, "{case}");
                    // Each is stored once, in order, with its own payload.
                    let stored: Vec<_> = store
                        .websocket()
                        .into_iter()
                        .map(|m| {
                            let text = String::from_utf8(m.sent).expect("text");
                            (text, m.completeness, m.provenance)
                        })
                        .collect();
                    let expected: Vec<_> = texts
                        .iter()
                        .enumerate()
                        .map(|(n, text)| {
                            let how = if passes(n) { "relayed" } else { "dropped" };
                            (text.clone(), "complete".to_owned(), how.to_owned())
                        })
                        .collect();
                    assert_eq!(stored, expected, "{case}");
                }
            }
        }
    }
}

/// bn-3flm1: one read with the end of the message under way and more behind
/// it: control frames, several messages, a Close and what follows it.
#[test]
fn a_read_that_ends_the_message_under_way_is_judged_from_there() {
    let mut seed = 9500;
    for (direction, way) in BOTH_WAYS {
        let text = |payload: &str| frame_of(direction, 0x81, payload.as_bytes());
        let ping = frame_of(direction, 0x89, b"p");
        let close = frame_of(direction, 0x88, &[3, 232]);
        let first = text("secret under way");
        let begun = frame_of(direction, 0x01, b"secret ");
        let ended = frame_of(direction, 0x80, b"begun");
        let (a, b, open) = (text("secret a"), text("secret b"), text("open"));
        // What was read before the rule, the read after it, and what of that
        // goes on.
        let cut = first.len() - 3;
        for (what, before, after, kept) in [
            (
                "a ping between",
                first[..cut].to_vec(),
                [&first[cut..], &ping, &a, &ping, &open].concat(),
                [&first[cut..], &ping, &ping, &open].concat(),
            ),
            (
                "several messages",
                first[..cut].to_vec(),
                [&first[cut..], &a, &b, &open, &a].concat(),
                [&first[cut..], &open[..]].concat(),
            ),
            (
                "fragments under way, a ping inside",
                begun,
                [&ping[..], &ended, &a, &open].concat(),
                [&ping[..], &ended, &open].concat(),
            ),
            (
                "a ping under way",
                ping[..1].to_vec(),
                [&ping[1..], &a, &open].concat(),
                [&ping[1..], &open].concat(),
            ),
            (
                "a Close and more",
                first[..cut].to_vec(),
                [&first[cut..], &a, &close, &open].concat(),
                [&first[cut..], &close[..]].concat(),
            ),
            (
                "a Close right behind it",
                first[..cut].to_vec(),
                [&first[cut..], &close, &open].concat(),
                [&first[cut..], &close[..]].concat(),
            ),
        ] {
            seed += 1;
            let store = Store::start();
            let rule = Some((1, drop_secrets(direction)));
            let pieces = vec![before.clone(), after];
            let got = with_rule_at(seed, &store, LuaEvents::off(), direction, pieces, rule);
            assert_eq!(got, [before, kept].concat(), "{way}: {what}");
        }
    }
}

/// The connection ends while the end of the client's message under way waits
/// to be written. `behind` came in the same read. Returns the stored messages'
/// payloads with what became of them, and the flow's tags.
fn ended_with_a_rest(seed: u64, behind: &[u8]) -> (Vec<(String, String)>, Vec<String>) {
    let way = BOTH_WAYS[0].0;
    let first = frame_of(way, 0x81, b"under way");
    let cut = first.len() - 3;
    let head = {
        let net = VirtualNet::new();
        quiet_origin(&net, TAKEOVER, Vec::new());
        let store = Store::start();
        let options = opts(&store, &no_rules(), LuaEvents::off());
        send(seed, &net, options, Vec::new());
        at_origin(&net).0.len()
    };
    let net = VirtualNet::new();
    quiet_origin(&net, TAKEOVER, Vec::new());
    let taken = u64::try_from(head + cut).expect("small");
    net.fault_dialer(
        addr(ORIGIN),
        FaultPlan::new().write(DirPlan::new().stall_at(taken, Duration::from_secs(60))),
    );
    let mut store = Store::start();
    let rules = no_rules();
    let live = rules.clone();
    let gate = SandboxGate::new();
    gate.open();
    let mut options = opts(&store, &rules, LuaEvents::off());
    options.sandbox = Some(gate.clone());
    let start = first[..cut].to_vec();
    let read = [&first[cut..], behind].concat();
    run(seed, &net, options, move |cx, net| async move {
        let mut stream = upgraded(&net).await;
        stream.write_all(&start).await.expect("start");
        sleep(cx.now(), Duration::from_millis(20)).await;
        live.replace(&drop_secrets(way)).expect("rule");
        stream.write_all(&read).await.expect("the rest");
        sleep(cx.now(), Duration::from_millis(100)).await;
        gate.close();
        let _ = stream.read_to_end(&mut Vec::new()).await;
    });
    assert_eq!(at_origin(&net).1, first[..cut]);
    let stored = store
        .websocket()
        .into_iter()
        .map(|m| (String::from_utf8_lossy(&m.sent).into_owned(), m.provenance))
        .collect();
    (stored, tags(&mut store))
}

/// bn-3flm1: the messages behind the one under way were received and never
/// sent, and are stored so. th-142i4d: what could not be read or parsed there
/// is tagged as it is anywhere else.
#[test]
fn what_waits_behind_the_message_under_way_is_stored_when_the_relay_ends_first() {
    let way = BOTH_WAYS[0].0;
    let secret = frame_of(way, 0x81, b"secret");
    let broken = frame_of(way, 0x83, b"no such opcode");
    let corrupt = frame_of(way, 0xc1, &[0xff; 12]);
    for (seed, behind, tag) in [
        (9600, secret.clone(), None),
        (
            9601,
            [&secret[..], &broken].concat(),
            Some(format!(
                "{STOPPED_TAG_PREFIX}client_to_server:unknown-opcode"
            )),
        ),
        (
            9602,
            [&secret[..], &corrupt].concat(),
            Some(format!("{UNREAD_TAG_PREFIX}client_to_server:corrupt")),
        ),
    ] {
        let (stored, tags) = ended_with_a_rest(seed, &behind);
        assert_eq!(stored[0].0, "under way", "{tag:?}");
        assert_eq!(stored[1], ("secret".to_owned(), "dropped".to_owned()));
        assert!(stored[2..].iter().all(|(_, how)| how == "dropped"));
        let of_the_rest: Vec<_> = tags
            .into_iter()
            .filter(|t| t.starts_with("websocket-"))
            .collect();
        assert_eq!(of_the_rest, Vec::from_iter(tag));
    }
}

/// One message of the property below.
#[derive(Debug, Clone)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts of a generated message"
)]
struct Sent {
    text: bool,
    secret: bool,
    compressed: bool,
    fragments: usize,
    ping: bool,
}

fn sent_message() -> impl proptest::strategy::Strategy<Value = Sent> {
    use proptest::prelude::{Strategy, any};
    (
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        1_usize..4,
        any::<bool>(),
    )
        .prop_map(|(text, secret, compressed, fragments, ping)| Sent {
            text,
            secret,
            compressed,
            fragments,
            ping,
        })
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig {
        failure_persistence: None,
        ..proptest::prelude::ProptestConfig::with_cases(64)
    })]

    /// bn-3flm1: whatever is sent, however it is split and whenever the rule
    /// comes, the rule judges every message that begins after it, and the
    /// receiver reads all the others whole, in order, with every ping.
    #[test]
    fn a_rule_added_at_any_moment_judges_every_message_that_begins_after_it(
        messages in proptest::collection::vec(sent_message(), 2..9),
        sizes in proptest::collection::vec(1_usize..70, 1..6),
        moment in 0_usize..24,
        client in proptest::prelude::any::<bool>(),
        seed in 0_u64..1000,
    ) {
        let direction = BOTH_WAYS[usize::from(!client)].0;
        let mut zip = Zip::new(TAKEOVER);
        let mut wire = Vec::new();
        // Where each message begins, what it says, and whether the rule is
        // about it. A ping comes before the last fragment, or before the
        // message when it has only one.
        let mut sent = Vec::new();
        for (n, m) in messages.iter().enumerate() {
            let payload = format!("{} {n} and some more", if m.secret { "secret" } else { "open" });
            let body = if m.compressed {
                zip.message(payload.as_bytes())
            } else {
                payload.clone().into_bytes()
            };
            let ping = frame_of(direction, 0x89, b"ping");
            if m.ping && m.fragments == 1 {
                sent.push((wire.len(), WsOpcode::Ping, b"ping".to_vec(), false));
                wire.extend(&ping);
            }
            let begins = wire.len();
            let parts: Vec<&[u8]> = body.chunks(body.len().div_ceil(m.fragments)).collect();
            for (k, part) in parts.iter().enumerate() {
                let last = k + 1 == parts.len();
                if m.ping && m.fragments > 1 && last {
                    sent.push((wire.len(), WsOpcode::Ping, b"ping".to_vec(), false));
                    wire.extend(&ping);
                }
                let opcode = match (k, m.text) {
                    (0, true) => 1,
                    (0, false) => 2,
                    _ => 0,
                };
                let rsv = if k == 0 && m.compressed { 0x40 } else { 0 };
                let fin = if last { 0x80 } else { 0 };
                wire.extend(frame_of(direction, fin | rsv | opcode, part));
            }
            let opcode = if m.text { WsOpcode::Text } else { WsOpcode::Binary };
            sent.push((begins, opcode, payload.into_bytes(), m.text && m.secret));
        }
        let (mut pieces, mut at) = (Vec::new(), 0);
        for size in sizes.iter().cycle() {
            if at == wire.len() {
                break;
            }
            let end = (at + size).min(wire.len());
            pieces.push(wire[at..end].to_vec());
            at = end;
        }
        let moment = moment % pieces.len();
        let before: usize = pieces[..moment].iter().map(Vec::len).sum();
        let expected: Vec<_> = sent
            .into_iter()
            .filter(|(begins, _, _, covered)| !covered || *begins < before)
            .map(|(_, opcode, payload, _)| (opcode, payload))
            .collect();
        let store = Store::start();
        let rule = Some((moment, drop_secrets(direction)));
        let got = with_rule_at(seed, &store, LuaEvents::off(), direction, pieces, rule);
        proptest::prop_assert_eq!(read_by_receiver(direction, &got), expected);
    }
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig {
        failure_persistence: None,
        ..proptest::prelude::ProptestConfig::with_cases(32)
    })]

    /// Whatever a client sends, however it is split and wherever it ends, with
    /// a rule on text that matches nothing the server only gets frames that
    /// were sent, in order, that keep the protocol, and no part of a text
    /// message that no rule could judge.
    #[test]
    fn a_covered_receiver_only_gets_frames_that_could_be_judged(
        frames in proptest::collection::vec((
            proptest::sample::select(vec![
                0x81_u8, 0x01, 0x80, 0x00, 0x82, 0x88, 0x89, 0xa1, 0x91, 0x83, 0x8b, 0xc1, 0x09,
            ]),
            proptest::collection::vec(proptest::prelude::any::<u8>(), 0..6),
            proptest::prelude::prop::bool::weighted(0.1),
        ), 1..7),
        size in 1_usize..24,
        lost in 0_usize..12,
        seed in 0_u64..1000,
    ) {
        use teapot_engine::websocket::frames::{Observed, Observer, Reading};
        let mut bytes: Vec<u8> = frames
            .iter()
            .flat_map(|(first, payload, unmasked)| {
                let way = if *unmasked {
                    WebSocketDirection::ServerToClient
                } else {
                    WebSocketDirection::ClientToServer
                };
                frame_of(way, *first, payload)
            })
            .collect();
        bytes.truncate(bytes.len() - lost.min(bytes.len()));
        let pieces = bytes.chunks(size).map(<[u8]>::to_vec).collect();
        let store = Store::start();
        let mut section = section(WebSocketDirection::ClientToServer, 8, 10);
        section.websocket_rules[0].payload_contains = Some("matches nothing".to_owned());
        let options = opts(&store, &intercept(&section), LuaEvents::off());
        let way = WebSocketDirection::ClientToServer;
        let got = through(seed, options, "x-rsv2-none", way, pieces);
        let mut seen = Vec::new();
        let mut observer =
            Observer::new(WsDirection::ClientToServer, 1 << 20, Reading::Plain).track();
        observer.feed(&got, &mut seen);
        let stopped = seen.iter().any(|o| matches!(o, Observed::Stopped(_)));
        proptest::prop_assert!(!stopped, "{got:02x?} of {bytes:02x?}");
        let spans = observer.take_spans();
        let (mut sent, mut at) = (&bytes[..], 0);
        for span in &spans {
            let end = usize::try_from(span.end).expect("small");
            let frame = &got[at..end];
            let found = sent.windows(frame.len()).position(|window| window == frame);
            proptest::prop_assert!(found.is_some(), "{got:02x?} of {bytes:02x?}");
            sent = &sent[found.unwrap_or_default() + frame.len()..];
            at = end;
        }
        // Only a binary message, which the rule does not cover, may be open.
        seen.clear();
        observer.finish(&mut seen);
        let binary = matches!(
            seen.last(),
            Some(Observed::Message(m)) if m.opcode == WsOpcode::Binary
        );
        proptest::prop_assert!(
            binary || (seen.is_empty() && at == got.len() && spans.last().is_none_or(|s| s.fin)),
            "{got:02x?} of {bytes:02x?}"
        );
    }
}
