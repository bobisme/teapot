//! The per-resume instruction limit in the check state (plan 8, 11; bn-3tp9).
//!
//! Each `resume` gets [`crate::Limits::check_instructions`] instructions
//! (`Thread::set_hook`, or a state hook keyed by the running coroutine),
//! reset at every resume, so a job that yields often is never killed and a
//! job that spins without yielding ends with
//! [`crate::error::ErrorKind::InstructionLimit`] naming script and job while
//! the other jobs go on. Spike 3 did not test this.
//!
//! Owner: bn-3tp9.
