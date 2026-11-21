//! Lab tests of bn-2zkj (M3, notes/m3-layout.md).
//!
//! The hook state from the engine: round trip, Busy, deadline and late
//! reply, a Lua error and the call after it, stop joins the thread within
//! 1 s with a call in flight.
//!
//! These run on the real asupersync runtime, not the lab runtime: the hook
//! thread is a real OS thread the lab cannot schedule, and under the lab's
//! virtual time the clock would jump to the deadline as soon as the task
//! waits, so every call would time out. Nothing here asserts a wall-clock
//! upper bound (WORKER rule 11): "at once" is shown by a single poll, "within
//! 1 s" by `StopOutcome::Joined` (the host joins only inside its 1 s bound),
//! and "the hook was still running at the timeout" by the late-reply count.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use asupersync::Cx;
use asupersync::runtime::RuntimeBuilder;
use teapot_engine::lua::Lua;
use teapot_engine::lua::call::{HookCaller, HookRequest};
use teapot_lua::handoff::{FlowChange, HookEvent, HookOutcome, HookRef};
use teapot_lua::hook::{StopOutcome, chunk};
use teapot_lua::script::Generation;
use teapot_lua::{ErrorKind, Limits};
use teapot_store::config::lua::LuaConfig;

/// Only a hang guard (WORKER rule 11).
const HANG_GUARD: Duration = Duration::from_secs(30);

fn on_runtime<T>(scenario: impl AsyncFnOnce(&Cx) -> T) -> T {
    let rt = RuntimeBuilder::new()
        .worker_threads(2)
        .build()
        .expect("runtime");
    rt.block_on(async move {
        let cx = Cx::current().expect("cx");
        scenario(&cx).await
    })
}

fn request(event: HookEvent) -> HookRequest {
    HookRequest {
        generation: Generation(1),
        event,
        hooks: vec![HookRef { script: 0, hook: 0 }],
        flow: None,
    }
}

/// Limits with no instruction budget, so a long hook is ended only by the
/// deadline or by stop (bn-2zqg's budget would otherwise end it).
fn unbudgeted(queue: usize) -> Limits {
    Limits {
        hook_queue: queue,
        hook_instructions: u64::MAX,
        ..Limits::default()
    }
}

fn tags(outcome: &HookOutcome) -> Vec<String> {
    match outcome {
        HookOutcome::Done(change) => change.tags.clone(),
        other => panic!("not done: {other:?}"),
    }
}

/// Waits (runtime sleeps) until `caller` has dropped `n` late replies.
async fn until_late(cx: &Cx, caller: &HookCaller, n: u64) {
    let began = cx.now();
    while caller.late_replies() < n {
        assert!(
            Duration::from_nanos(cx.now().duration_since(began)) < HANG_GUARD,
            "no late reply"
        );
        asupersync::time::sleep(cx.now(), Duration::from_millis(5)).await;
    }
}

/// A hook that spins on `request` and answers anything else at once.
const SPIN: &str = "return function(event)
  if event == 'request' then while true do end end
  return { 'quick' }
end";

#[test]
fn a_call_round_trips() {
    let caller = HookCaller::start(
        &Limits::default(),
        chunk(
            "tagger",
            "return function(event, op) return { event .. ':' .. op } end",
        ),
    )
    .expect("start");
    on_runtime(async |cx| {
        let first = caller.call(cx, request(HookEvent::Request)).await;
        let second = caller.call(cx, request(HookEvent::Response)).await;
        assert_ne!(first.op, second.op);
        assert_eq!(tags(&first.outcome), [format!("request:{}", first.op)]);
        assert_eq!(tags(&second.outcome), [format!("response:{}", second.op)]);
    });
    assert_eq!(caller.late_replies(), 0);
    assert_eq!(caller.stop(), StopOutcome::Joined);
}

#[test]
fn a_full_queue_is_busy_and_the_caller_returns_at_once() {
    let caller = HookCaller::start(&unbudgeted(1), chunk("spin", SPIN)).expect("start");
    on_runtime(async |cx| {
        // The first call is in flight (it times out while the thread spins),
        // so the queue is empty again.
        let spinning = caller.call(cx, request(HookEvent::Request)).await;
        assert_eq!(spinning.outcome, HookOutcome::TimedOut);
        let mut poll = Context::from_waker(Waker::noop());
        // The second fills the one-place queue and waits.
        let mut queued = pin!(caller.call(cx, request(HookEvent::Response)));
        assert!(queued.as_mut().poll(&mut poll).is_pending());
        // The third is refused on its first poll: no wait at all.
        let mut refused = pin!(caller.call(cx, request(HookEvent::Response)));
        match refused.as_mut().poll(&mut poll) {
            Poll::Ready(reply) => assert_eq!(reply.outcome, HookOutcome::Busy),
            Poll::Pending => panic!("a full queue made the caller wait"),
        }
        // Stop ends the spinning call and drops the queued one: its wait
        // ends with Stopped, not at the deadline.
        assert_eq!(caller.stop(), StopOutcome::Joined);
        assert_eq!(queued.await.outcome, HookOutcome::Stopped);
        let after = caller.call(cx, request(HookEvent::Response)).await;
        assert_eq!(after.outcome, HookOutcome::Stopped);
    });
    // The spinning call's own answer (Stopped) came after its wait ended.
    assert_eq!(caller.late_replies(), 1);
}

#[test]
fn a_one_second_hook_times_out_at_the_deadline_and_its_late_reply_is_ignored() {
    // At least 1 s of wall time: `os.time` has whole seconds, so wait for
    // the second after next (`os.clock` is the process's CPU time, which
    // other test threads speed up).
    let slow = "return function(event)
      if event == 'request' then
        local t0 = os.time()
        while os.time() < t0 + 2 do end
        return { 'late' }
      end
      return { 'next' }
    end";
    let caller = HookCaller::start(&unbudgeted(16), chunk("slow", slow)).expect("start");
    assert_eq!(caller.deadline(), Duration::from_millis(100));
    on_runtime(async |cx| {
        let began = cx.now();
        let reply = caller.call(cx, request(HookEvent::Request)).await;
        let waited = Duration::from_nanos(cx.now().duration_since(began));
        assert_eq!(reply.outcome, HookOutcome::TimedOut);
        assert!(
            waited >= caller.deadline(),
            "returned before the deadline: {waited:?}"
        );
        // The hook is still running: its reply has not come yet.
        assert_eq!(caller.late_replies(), 0);
        // When it does, it is dropped, and the thread takes the next call.
        until_late(cx, &caller, 1).await;
        let next = caller.call(cx, request(HookEvent::Response)).await;
        assert_eq!(tags(&next.outcome), ["next"]);
    });
    assert_eq!(caller.late_replies(), 1);
    assert_eq!(caller.stop(), StopOutcome::Joined);
}

#[test]
fn a_lua_error_is_returned_and_the_next_call_works() {
    let source = "return function(event)
  if event == 'request' then
    error('no orders today')
  end
  return { 'fine' }
end";
    let caller = HookCaller::start(&Limits::default(), chunk("orders", source)).expect("start");
    on_runtime(async |cx| {
        let failed = caller.call(cx, request(HookEvent::Request)).await;
        let HookOutcome::Failed { error, partial } = failed.outcome else {
            panic!("not failed: {:?}", failed.outcome);
        };
        assert_eq!(error.script, "orders");
        assert_eq!(error.kind, ErrorKind::Runtime);
        assert_eq!(error.line, Some(3));
        assert_eq!(error.message, "no orders today");
        assert_eq!(error.to_string(), "orders:3: no orders today");
        assert_eq!(partial, FlowChange::default());
        let next = caller.call(cx, request(HookEvent::Response)).await;
        assert_eq!(tags(&next.outcome), ["fine"]);
    });
    assert_eq!(caller.stop(), StopOutcome::Joined);
}

#[test]
fn stop_joins_the_thread_within_one_second_with_a_call_in_flight() {
    let caller = HookCaller::start(&unbudgeted(16), chunk("spin", SPIN)).expect("start");
    on_runtime(async |cx| {
        let reply = caller.call(cx, request(HookEvent::Request)).await;
        assert_eq!(reply.outcome, HookOutcome::TimedOut);
    });
    // The call is still spinning on the thread. `Joined` means the thread
    // ended inside `STOP_BOUND` (1 s); past it the host reports `Detached`.
    assert_eq!(caller.late_replies(), 0);
    assert_eq!(caller.stop(), StopOutcome::Joined);
    assert_eq!(caller.late_replies(), 1, "the interrupted call answered");
    assert_eq!(caller.stop(), StopOutcome::AlreadyStopped);
}

#[test]
fn the_engine_host_starts_answers_and_stops() {
    let lua = Lua::start(&LuaConfig::default());
    on_runtime(async |cx| {
        // No scripts are loaded yet (bn-3vtc): a call changes nothing.
        let reply = lua.hook().call(cx, request(HookEvent::Request)).await;
        assert_eq!(reply.outcome, HookOutcome::Done(FlowChange::default()));
    });
    lua.stop();
    assert_eq!(lua.hook().stop(), StopOutcome::AlreadyStopped);
}
