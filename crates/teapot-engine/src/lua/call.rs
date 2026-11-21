//! One hook call from an async task (plan 5.4, 8; spike 3; bn-2zkj).
//!
//! Makes an asupersync `oneshot`, wraps its sender's `send_blocking` as the
//! call's `teapot_lua::handoff::ReplyFn`, `try_send`s the
//! `teapot_lua::handoff::HookCall` (full: `HookOutcome::Busy` at once) and
//! awaits `asupersync::time::timeout(cx.now(), limits.hook_deadline, rx)`
//! (expired: `HookOutcome::TimedOut`; the late reply goes nowhere). Never
//! blocks an async worker.
//!
//! Owner: bn-2zkj.
