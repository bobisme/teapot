//! bn-3dgxq: what a hook or an intercept rule covers and cannot see. A `101`
//! that is not a valid WebSocket handshake closes the connection there; a
//! message over the cap passes, tagged for what covers it.

use teapot_engine::lua::events::WS_SKIPPED_TAG;

use super::compressed::{
    BOTH_WAYS, REWRITE, TAKEOVER, at_origin, frame_of, no_rules, opts, rule_for, rule_for_payload,
    tags, through,
};
use super::later_hooks::Reloads;
use super::*;

const TO_CLIENT: &[u8] = b"server bytes";
const TO_SERVER: &[u8] = b"client bytes";

/// Handshakes that are not valid: the reason, the request, and the `101`.
fn invalid_handshakes() -> Vec<(&'static str, Vec<u8>, String)> {
    let request = String::from_utf8(upgrade()).expect("text");
    let answer = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ACCEPT}\r\n\r\n"
    );
    let key = format!("sec-websocket-key: {KEY}\r\n");
    assert!(request.contains(&key));
    let accept = format!("Sec-WebSocket-Accept: {ACCEPT}\r\n");
    let valid = request.clone().into_bytes();
    vec![
        (
            "accept-mismatch",
            valid.clone(),
            answer.replace(ACCEPT, "AAAAAAAAAAAAAAAAAAAAAAAAAAA="),
        ),
        (
            "accept-mismatch",
            valid.clone(),
            answer.replace(&accept, ""),
        ),
        (
            "response-upgrade",
            valid,
            answer.replace("Upgrade: websocket", "Upgrade: other"),
        ),
        ("no-key", request.replace(&key, "").into_bytes(), answer),
    ]
}

/// An origin that answers with `head` and `TO_CLIENT` in one write, then
/// writes each of `later`, 100 ms apart, and reads to the end.
fn origin(net: &VirtualNet, head: &str, later: Vec<Vec<u8>>) {
    let first = [head.as_bytes(), TO_CLIENT].concat();
    net.peer(
        addr(ORIGIN),
        Peer::handler(move |cx, conn| {
            let (first, later) = (first.clone(), later.clone());
            async move {
                let mut stream = conn.stream;
                if read_head(&mut stream).await.is_none() || stream.write_all(&first).await.is_err()
                {
                    return;
                }
                for piece in later {
                    sleep(cx.now(), Duration::from_millis(100)).await;
                    if stream.write_all(&piece).await.is_err() {
                        return;
                    }
                }
                let _ = stream.read_to_end(&mut Vec::new()).await;
                let _ = stream.shutdown().await;
            }
        }),
    );
}

/// Nothing after the `101` goes on either way, not even what came with the
/// heads, where a rule or a hook covers the flow. Else all of it does.
#[test]
fn a_101_that_is_no_handshake_closes_where_something_covers_the_flow() {
    let hooks = ScriptHost::load(&[("rewrite", REWRITE)]);
    let mut seed = 1100;
    for (reason, request, head) in invalid_handshakes() {
        for (cover, rules, lua, closes) in [
            (
                "rule up",
                rule_for(BOTH_WAYS[0].0, "192.0.2.10"),
                LuaEvents::off(),
                true,
            ),
            (
                "rule down",
                rule_for_payload(BOTH_WAYS[1].0, "never"),
                LuaEvents::off(),
                true,
            ),
            ("hook", no_rules(), lua_events(&hooks), true),
            (
                "other host",
                rule_for(BOTH_WAYS[0].0, "other.test"),
                LuaEvents::off(),
                false,
            ),
            ("neither", no_rules(), LuaEvents::off(), false),
        ] {
            seed += 1;
            let case = format!("{reason}: {cover}");
            let net = VirtualNet::new();
            origin(&net, &head, Vec::new());
            let mut store = Store::start();
            let options = opts(&store, &rules, lua);
            let sent = [&request[..], TO_SERVER].concat();
            let back = run(seed, &net, options, move |cx, net| async move {
                let mut stream = client(&net);
                stream.write_all(&sent).await.expect("upgrade");
                // A client that ends its side before the 101 gets none.
                sleep(cx.now(), Duration::from_millis(50)).await;
                let _ = stream.shutdown().await;
                let mut back = Vec::new();
                let _ = stream.read_to_end(&mut back).await;
                back
            });
            let end = back.windows(4).position(|w| w == b"\r\n\r\n");
            let end = end.expect("the 101") + 4;
            assert!(back.starts_with(b"HTTP/1.1 101"), "{case}");
            let (down, up) = if closes {
                (&b""[..], &b""[..])
            } else {
                (TO_CLIENT, TO_SERVER)
            };
            assert_eq!(&back[end..], down, "{case}");
            assert_eq!(at_origin(&net).1, up, "{case}");
            let mut expected = vec![format!("websocket-handshake:{reason}")];
            expected.push(if closes {
                format!("websocket-closed-handshake:{reason}")
            } else {
                "upgrade-raw".to_owned()
            });
            expected.sort();
            assert_eq!(tags(&mut store), expected, "{case}");
        }
    }
}

/// A rule for one direction, or a hook (bn-urw5j), added while such a
/// connection is open, ends it before the next byte of either side goes on.
#[test]
fn a_rule_or_a_hook_added_later_closes_a_connection_without_a_handshake_at_the_next_bytes() {
    let (reason, request, head) = invalid_handshakes().remove(0);
    let mut seed = 1150;
    for rule_way in [Some(BOTH_WAYS[0].0), Some(BOTH_WAYS[1].0), None] {
        for client_sends in [true, false] {
            seed += 1;
            let case = format!("rule {rule_way:?}, the client sends: {client_sends}");
            let host = ScriptHost::load(&[]);
            let reloads = Reloads::of(&host);
            let net = VirtualNet::new();
            let later = if client_sends {
                Vec::new()
            } else {
                vec![b"before".to_vec(), b"after".to_vec()]
            };
            origin(&net, &head, later);
            let mut store = Store::start();
            let rules = no_rules();
            let live = rules.clone();
            let options = opts(&store, &rules, lua_events(&host));
            let request = request.clone();
            let back = run(seed, &net, options, move |cx, net| async move {
                let mut stream = client(&net);
                stream.write_all(&request).await.expect("upgrade");
                sleep(cx.now(), Duration::from_millis(50)).await;
                if client_sends {
                    stream.write_all(b"before").await.expect("before");
                }
                sleep(cx.now(), Duration::from_millis(100)).await;
                match rule_way {
                    Some(way) => {
                        live.replace(&section(way, 8, 10)).expect("rule");
                    }
                    None => reloads.add(),
                }
                if client_sends {
                    stream.write_all(b"after").await.expect("after");
                }
                let mut back = Vec::new();
                let _ = stream.read_to_end(&mut back).await;
                back
            });
            let (down, up) = if client_sends {
                (TO_CLIENT.to_vec(), &b"before"[..])
            } else {
                ([TO_CLIENT, b"before"].concat(), &b""[..])
            };
            assert!(back.ends_with(&[b"\r\n\r\n", &down[..]].concat()), "{case}");
            assert_eq!(at_origin(&net).1, up, "{case}");
            let mut expected = vec![
                "upgrade-raw".to_owned(),
                format!("websocket-closed-handshake:{reason}"),
                format!("websocket-handshake:{reason}"),
            ];
            expected.sort();
            assert_eq!(tags(&mut store), expected, "{case}");
        }
    }
}

/// A message over the cap passes, and the flow says what did not see it: a
/// hook, a rule, both, or nothing when neither covers the message. The same
/// for one that is held to its end and for one that is too long to hold.
#[test]
fn a_message_over_the_cap_is_tagged_for_what_covers_it() {
    let hooks = ScriptHost::load(&[("rewrite", REWRITE)]);
    let mut seed = 1200;
    for (direction, way) in BOTH_WAYS {
        let other = BOTH_WAYS[usize::from(way == "client_to_server")].0;
        for (first, len) in [(0x81, 2000), (0x81, 100 * 1024), (0x82, 2000)] {
            let frame = frame_of(direction, first, &vec![b'a'; len]);
            let text = first == 0x81;
            for (cover, rules, hook, rule) in [
                ("hook", no_rules(), true, false),
                // It may match in the part that was not kept.
                ("rule", rule_for_payload(direction, "never"), false, text),
                ("both", rule_for_payload(direction, "never"), true, text),
                (
                    "rule for the other way",
                    rule_for_payload(other, "never"),
                    false,
                    false,
                ),
            ] {
                seed += 1;
                let case = format!("{way} {first:#x} {len}: {cover}");
                let mut store = Store::start();
                let lua = if hook {
                    lua_events(&hooks)
                } else {
                    LuaEvents::off()
                };
                let options = Opts {
                    message_cap: Some(1024),
                    ..opts(&store, &rules, lua)
                };
                let pieces = frame.chunks(8 * 1024).map(<[u8]>::to_vec).collect();
                let got = through(seed, options, TAKEOVER, direction, pieces);
                assert_eq!(got, frame, "{case}");
                let tags = tags(&mut store);
                let has = |tag: &str| tags.iter().any(|t| t == tag);
                assert_eq!(
                    (has(WS_SKIPPED_TAG), has(BYTE_BUDGET_TAG)),
                    (hook, rule),
                    "{case}: {tags:?}"
                );
            }
        }
    }
}
