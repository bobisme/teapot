//! bn-urw5j: a `websocket_message` hook that a script reload adds or takes
//! away counts for the connections that are open, from the next message on,
//! as an intercept rule does; and each message is judged with the scope of
//! its own moment.

use std::path::PathBuf;

use teapot_engine::lua::events::{WS_EDITED_TAG, WS_REFUSED_TAG, WS_SKIPPED_TAG};
use teapot_engine::pipeline::capture::stall;
use teapot_engine::websocket::relay::HOLD_SLACK;

use super::compressed::{
    Act, BOTH_WAYS, acting, frame_of, opts, read_by_receiver, rule_for_payload, tags,
};
use super::*;

/// Uppercases every text message.
const UPPER: &str = "local t = require('teapot')\nt.on('websocket_message', function(flow)\n  if flow.message.type == 'text' then flow.message.text = flow.message.text:upper() end\nend)\n";

/// A host whose one script can come and go while a lab runs.
#[derive(Clone)]
pub(super) struct Reloads {
    script: PathBuf,
    lua: Arc<Lua>,
}

impl Reloads {
    #[allow(
        clippy::used_underscore_binding,
        reason = "the script is written in the host's own directory"
    )]
    pub(super) fn of(host: &ScriptHost) -> Self {
        Self {
            script: host._tmp.path().join("scripts/upper.lua"),
            lua: Arc::clone(&host.lua),
        }
    }

    pub(super) fn add(&self) {
        std::fs::write(&self.script, UPPER).expect("script");
        self.reload(true);
    }

    fn remove(&self) {
        std::fs::remove_file(&self.script).expect("script");
        self.reload(false);
    }

    /// On a thread of its own: a reload needs a real runtime.
    fn reload(&self, running: bool) {
        let lua = Arc::clone(&self.lua);
        std::thread::spawn(move || {
            crate::script_host::on_runtime(async |cx| {
                let set = lua.reload_scripts(cx, None).await.expect("reload");
                assert_eq!(set.running.iter().any(|id| id.name == "upper"), running);
            });
        })
        .join()
        .expect("reloaded");
    }
}

/// The hooks of `host`, under the scope of `rules`, as in the engine.
fn events(host: &ScriptHost, rules: &Intercept) -> LuaEvents {
    host.lua
        .events(rules.scope().clone())
        .with_service(Arc::new(Frozen(Arc::clone(&host.lua))))
}

fn texts(direction: WebSocketDirection, wire: &[u8]) -> Vec<String> {
    read_by_receiver(direction, wire)
        .into_iter()
        .map(|(_, payload)| String::from_utf8(payload).expect("text"))
        .collect()
}

/// The hook gets every message that begins after the load, not the one under
/// way, and none after it was taken away. While no script has a hook, every
/// byte goes on as it comes.
#[test]
fn a_hook_loaded_later_gets_the_messages_that_begin_after_it_until_it_goes() {
    for (seed, (direction, way)) in (1300..).zip(BOTH_WAYS) {
        let host = ScriptHost::load(&[]);
        let rules = no_rules_in_scope();
        let mut store = Store::start();
        let options = opts(&store, &rules, events(&host, &rules));
        let frame = |text: &str| frame_of(direction, 0x81, text.as_bytes());
        let two = frame("two");
        let pieces = vec![
            frame("one"),
            two[..4].to_vec(),
            [&two[4..], &frame("three")].concat(),
            frame("four"),
            frame("five"),
        ];
        let sent: Vec<usize> = pieces.iter().map(Vec::len).collect();
        let reloads = Reloads::of(&host);
        let act: Act = Arc::new(move |n, arrived| {
            match n {
                // Nothing was held.
                1 | 2 => assert_eq!(arrived, sent[..n].iter().sum::<usize>()),
                _ => {}
            }
            match n {
                2 => reloads.add(),
                4 => reloads.remove(),
                _ => {}
            }
        });
        let got = acting(seed, options, direction, pieces, act);
        assert_eq!(
            texts(direction, &got),
            ["one", "two", "THREE", "FOUR", "five"],
            "{way}"
        );
        assert!(
            tags(&mut store).contains(&format!("{WS_EDITED_TAG}:upper")),
            "{way}"
        );
    }
}

fn no_rules_in_scope() -> Intercept {
    intercept(&Section::default())
}

/// A message teapot holds whole already, for a rule, gets a hook that comes
/// while it is under way.
#[test]
fn a_hook_loaded_later_gets_the_message_that_a_rule_holds() {
    for (seed, (direction, way)) in (1310..).zip(BOTH_WAYS) {
        let host = ScriptHost::load(&[]);
        let rules = rule_for_payload(direction, "never");
        let store = Store::start();
        let options = opts(&store, &rules, events(&host, &rules));
        let frame = frame_of(direction, 0x81, b"held");
        let pieces = vec![frame[..4].to_vec(), frame[4..].to_vec()];
        let reloads = Reloads::of(&host);
        let act: Act = Arc::new(move |n, _| {
            if n == 1 {
                reloads.add();
            }
        });
        let got = acting(seed, options, direction, pieces, act);
        assert_eq!(texts(direction, &got), ["HELD"], "{way}");
    }
}

/// A rule may hold less than a hook. Once a hook comes, the hold that began
/// for the rule takes a message as large as the hook may see, and no more:
/// the bound in docs/limits.md, for a hook loaded later too.
#[test]
fn a_hook_loaded_later_raises_what_a_rule_holds_to_its_own_bound() {
    const LEN: usize = 200 * 1024;
    const PIECE: usize = 8 * 1024;
    let mut seed = 1320;
    for (direction, way) in BOTH_WAYS {
        for cap in [1024 * 1024, 1024_usize] {
            seed += 1;
            let case = format!("{way}, cap {cap}");
            let host = ScriptHost::load(&[]);
            let mut small = section(direction, 8, 10);
            small.websocket_rules[0].payload_contains = Some("never".to_owned());
            // A fifth of it is held for the rule: 1 KiB.
            small.websocket_message_retained_bytes = 5 * 1024;
            let rules = intercept(&small);
            let mut store = Store::start();
            let options = Opts {
                message_cap: Some(cap as u64),
                ..opts(&store, &rules, events(&host, &rules))
            };
            // The hold begins with this one, for the rule.
            let first = frame_of(direction, 0x81, b"first");
            let large = frame_of(direction, 0x81, &vec![b'a'; LEN]);
            let mut pieces = vec![first.clone()];
            pieces.extend(large.chunks(PIECE).map(<[u8]>::to_vec));
            let reloads = Reloads::of(&host);
            let sent: Vec<usize> = pieces.iter().map(Vec::len).collect();
            let bound = cap + usize::try_from(HOLD_SLACK).expect("small");
            let most = Arc::new(AtomicUsize::new(0));
            let held = Arc::clone(&most);
            let act: Act = Arc::new(move |n, arrived| {
                if n == 1 {
                    reloads.add();
                }
                held.fetch_max(sent[..n].iter().sum::<usize>() - arrived, Ordering::SeqCst);
            });
            let got = acting(seed, options, direction, pieces, act);
            let most = most.load(Ordering::SeqCst);
            assert!(most <= bound, "{case}: held {most}");
            let skipped = tags(&mut store).contains(&WS_SKIPPED_TAG.to_owned());
            if cap > LEN {
                let expected = ["first".to_owned(), "A".repeat(LEN)];
                assert!(texts(direction, &got) == expected, "{case}");
                assert!(!skipped, "{case}");
            } else {
                assert!(got == [first, large].concat(), "{case}");
                assert!(skipped, "{case}");
            }
        }
    }
}

/// Scope is asked for each message: an edit of a message that comes after the
/// scope was narrowed is refused, and the message goes on as it came.
#[test]
fn a_scope_narrowed_after_the_upgrade_refuses_the_next_edit() {
    for (seed, (direction, way)) in (1330..).zip(BOTH_WAYS) {
        let host = ScriptHost::load(&[("upper", UPPER)]);
        let rules = no_rules_in_scope();
        let mut store = Store::start();
        let options = opts(&store, &rules, events(&host, &rules));
        let pieces = ["one", "two"]
            .map(|text| frame_of(direction, 0x81, text.as_bytes()))
            .to_vec();
        let scope = rules.scope().clone();
        let act: Act = Arc::new(move |n, _| {
            if n == 1 {
                scope.replace(Scope::default());
            }
        });
        let got = acting(seed, options, direction, pieces, act);
        assert_eq!(texts(direction, &got), ["ONE", "two"], "{way}");
        assert_eq!(
            tags(&mut store)
                .into_iter()
                .filter(|tag| tag.starts_with("script-ws"))
                .collect::<Vec<_>>(),
            [
                format!("{WS_EDITED_TAG}:upper"),
                format!("{WS_REFUSED_TAG}:upper")
            ],
            "{way}"
        );
        let stats = host.lua.event_stats();
        assert_eq!((stats.ws_edited, stats.ws_refused), (1, 1), "{way}");
    }
}

/// [`Frozen`], and the scope is gone when the hook has answered.
struct Narrows(Frozen, ScopeSnapshot);

impl HookService for Narrows {
    fn call<'a>(&'a self, cx: &'a Cx, request: HookRequest) -> HookFuture<'a> {
        let reply = self.0.call(cx, request);
        self.1.replace(Scope::default());
        reply
    }

    fn notify(&self, request: HookRequest, done: Box<dyn FnOnce(HookOutcome) + Send>) {
        self.0.notify(request, done);
    }
}

/// Scope that goes during the hook's call: its edit is not sent, the message
/// goes on as it came.
#[test]
fn a_scope_narrowed_during_the_hook_refuses_its_edit() {
    for (seed, (direction, way)) in (1340..).zip(BOTH_WAYS) {
        let host = ScriptHost::load(&[("upper", UPPER)]);
        let rules = no_rules_in_scope();
        let mut store = Store::start();
        let frozen = Frozen(Arc::clone(&host.lua));
        let lua = host
            .lua
            .events(rules.scope().clone())
            .with_service(Arc::new(Narrows(frozen, rules.scope().clone())));
        let options = opts(&store, &rules, lua);
        let frame = frame_of(direction, 0x81, b"hello");
        let pieces = vec![frame.clone()];
        let got = acting(seed, options, direction, pieces, Arc::new(|_, _| {}));
        assert_eq!(got, frame, "{way}");
        let tags = tags(&mut store);
        assert!(
            tags.contains(&format!("{WS_REFUSED_TAG}:upper")),
            "{way}: {tags:?}"
        );
        assert!(
            !tags.contains(&format!("{WS_EDITED_TAG}:upper")),
            "{way}: {tags:?}"
        );
    }
}

/// Scope that goes while a script's edit is paused for the operator: a
/// forward sends the message as it came.
#[test]
fn a_scope_narrowed_during_a_pause_refuses_the_scripts_edit() {
    for (seed, (direction, way)) in (1350..).zip(BOTH_WAYS) {
        let host = ScriptHost::load(&[("upper", UPPER)]);
        let rules = rule_for_payload(direction, "HELLO");
        let mut store = Store::start();
        let options = opts(&store, &rules, events(&host, &rules));
        let frame = frame_of(direction, 0x81, b"hello");
        let pieces = vec![frame.clone(), frame_of(direction, 0x8a, b"")];
        let act: Act = Arc::new(move |n, _| {
            if n == 1 {
                let paused = rules.queue().websocket_list();
                assert_eq!(paused.len(), 1);
                rules.scope().replace(Scope::default());
                rules.websocket_forward(paused[0].id).expect("forward");
            }
        });
        let got = acting(seed, options, direction, pieces, act);
        assert_eq!(got[..frame.len()], frame, "{way}");
        assert!(
            tags(&mut store).contains(&format!("{WS_REFUSED_TAG}:upper")),
            "{way}"
        );
    }
}

/// [`Frozen`], and capture has no room once the hook has answered.
struct Stalls(Frozen);

impl HookService for Stalls {
    fn call<'a>(&'a self, cx: &'a Cx, request: HookRequest) -> HookFuture<'a> {
        let reply = self.0.call(cx, request);
        stall::hold();
        reply
    }

    fn notify(&self, request: HookRequest, done: Box<dyn FnOnce(HookOutcome) + Send>) {
        self.0.notify(request, done);
    }
}

/// th-tugh7t: scope that goes while a tag of the hook waits for capture. A
/// rule for flows in scope does not queue the message then, and one that
/// still matches does not show the operator the script's edit.
#[test]
fn a_scope_narrowed_while_a_tag_waits_counts_for_the_queue() {
    const TAGS: &str = "local t = require('teapot')\nt.on('websocket_message', function(flow) flow:tag('seen') end)\n";
    let mut seed = 1360;
    for (direction, way) in BOTH_WAYS {
        for (script, filter, pauses) in [
            (TAGS, None, false),
            (UPPER, None, false),
            (UPPER, Some("host:192.0.2.10"), true),
        ] {
            seed += 1;
            let case = format!("{way}, {filter:?}, {script}");
            let host = ScriptHost::load(&[("upper", script)]);
            let mut section = section(direction, 8, 10);
            // Without a filter a rule is for flows in scope.
            section.websocket_rules[0].filter = filter.map(str::to_owned);
            section.websocket_rules[0].payload_contains = None;
            let rules = intercept(&section);
            let mut store = Store::start();
            let lua = host
                .lua
                .events(rules.scope().clone())
                .with_service(Arc::new(Stalls(Frozen(Arc::clone(&host.lua)))));
            let options = opts(&store, &rules, lua);
            let frame = frame_of(direction, 0x81, b"secret");
            let pong = frame_of(direction, 0x8a, b"");
            let pieces = vec![frame.clone(), pong.clone(), pong.clone()];
            let len = frame.len();
            let what = case.clone();
            let act: Act = Arc::new(move |n, arrived| {
                let paused = rules.queue().websocket_list();
                match n {
                    1 => {
                        assert!(paused.is_empty(), "{what}: the tag waits");
                        assert_eq!(arrived, 0, "{what}: the tag waits");
                        rules.scope().replace(Scope::default());
                        stall::release();
                    }
                    2 if pauses => {
                        assert_eq!(paused.len(), 1, "{what}");
                        let held = rules.queue().websocket_get(paused[0].id).expect("held");
                        assert_eq!(held.snapshot.payload, b"secret", "{what}");
                        rules.websocket_forward(held.id).expect("forward");
                    }
                    2 => {
                        assert!(paused.is_empty(), "{what}: {paused:?}");
                        assert!(arrived >= len, "{what}: {arrived}");
                    }
                    _ => {}
                }
            });
            let got = acting(seed, options, direction, pieces, act);
            assert_eq!(got, [&frame[..], &pong, &pong].concat(), "{case}");
            let refused = tags(&mut store).contains(&format!("{WS_REFUSED_TAG}:upper"));
            assert_eq!(refused, script == UPPER, "{case}");
        }
    }
}
