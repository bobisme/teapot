//! Spike 2 (bn-1lr): frankentui 0.7.0 widgets and the engine bridge under load.
//!
//! `flow`   synthetic flow summaries and their one-line rendering.
//! `bridge` producer -> bounded queue -> store writer -> view store, plus the
//!          custom `Subscription` that keeps at most one `Dirty` outstanding.
//! `app`    the ftui `Model` (list, detail pane, filter line, status line,
//!          tabs, palette, modal, toast).
//!
//! No "seal approach" variant was built: every pass mark passed on the ftui
//! runtime, and the brief asks for it only on a miss.

pub mod app;
pub mod bridge;
pub mod flow;

/// CLOCK_MONOTONIC in nanoseconds. Shared between the TUI and the harness
/// processes so cross-process latencies can be computed.
pub fn mono_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: valid pointer to a timespec on the stack.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// Name the current thread at the OS level (visible in /proc/<pid>/task/*/comm),
/// so the harness can attribute CPU per thread.
pub fn set_os_thread_name(name: &str) {
    let mut buf = [0u8; 16];
    let n = name.len().min(15);
    buf[..n].copy_from_slice(&name.as_bytes()[..n]);
    // SAFETY: NUL-terminated buffer of at most 16 bytes, current thread.
    unsafe { libc::pthread_setname_np(libc::pthread_self(), buf.as_ptr().cast()) };
}
