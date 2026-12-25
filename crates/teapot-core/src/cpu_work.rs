//! bn-2jtwq: tests of a parser's cost compare the CPU time of two inputs on
//! one machine at one moment, never a time with a number of seconds: that
//! also measures how loaded the machine is.

use std::time::Duration;

/// The least CPU time of this thread that `run` took, of five runs: load can
/// only add to it.
pub fn least<T>(mut run: impl FnMut() -> T) -> Duration {
    let now = || {
        let now = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
        Duration::try_from(now).expect("a time since the thread started")
    };
    (0..5)
        .map(|_| {
            let started = now();
            std::hint::black_box(run());
            now().saturating_sub(started)
        })
        .min()
        .expect("five runs")
}

/// Fails when `large` takes more than `times` the CPU time of `small`.
pub fn assert_at_most<A, B>(times: u32, small: impl FnMut() -> A, large: impl FnMut() -> B) {
    let (small, large) = (least(small), least(large));
    assert!(
        large <= small * times,
        "{large:?} is more than {times} times {small:?}"
    );
}
