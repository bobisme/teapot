//! The check state: a coroutine scheduler (plan 5.4, 8; spike 3; bn-1qnr).
//!
//! `CheckHost::start(limits, runner, ...)` spawns a std thread with a second
//! `mlua::Lua` and a blocking receive loop over one queue carrying jobs
//! ([`crate::ops::Job`]), completions, cancels and stop. Each job is a
//! coroutine driven with `Thread::resume` and `Thread::status`. A yielding
//! call is a Lua wrapper around `coroutine.yield(op)`: the host gives it an
//! [`crate::handoff::OpId`], hands it to the [`crate::ops::OpRunner`], parks
//! the coroutine and resumes it with the completion. A completion for an
//! unknown op is ignored; a cancelled or stopped job drops its coroutines.
//! The thread holds a sender to its own queue, so it ends only on the
//! explicit stop message. A yielding call outside a coroutine raises
//! [`crate::error::OUTSIDE_COROUTINE`] (`coroutine.isyieldable()`).
//!
//! Owner: bn-1qnr. `budget` (the per-resume instruction limit) is bn-3tp9's.

pub mod budget;
