//! Spawning a program that may have just been written.
//!
//! On Linux, `exec` of a file that any process still holds open for writing
//! fails with `ETXTBSY` ("Text file busy"). That happens in real use (a
//! package manager replacing `playpen` while teapot probes it) and in tests:
//! a test writes an executable script and runs it at once, while another
//! thread forks and the child inherits the write descriptor for the moment
//! before it execs. The window is short, so the cure is to try again after a
//! brief pause, as Go's `os/exec` tests do. Nothing is serialised.

use std::io;
use std::process::{Child, Command, Output};
use std::time::Duration;

/// How many times the call is tried in all.
pub const ATTEMPTS: u32 = 20;

/// The pause before the next try; it grows with each failure, up to a cap.
const PAUSE: Duration = Duration::from_millis(5);

/// Whether `e` is `ETXTBSY`.
pub fn is_text_file_busy(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::ExecutableFileBusy
}

/// Runs `attempt` until it stops failing with `ETXTBSY`, at most [`ATTEMPTS`]
/// times, calling `pause` with a growing delay between tries. Any other
/// error, and the last `ETXTBSY`, is returned as it is.
pub fn retry_text_busy<T>(
    mut attempt: impl FnMut() -> io::Result<T>,
    mut pause: impl FnMut(Duration),
) -> io::Result<T> {
    let mut tries = 1;
    loop {
        match attempt() {
            Err(e) if is_text_file_busy(&e) && tries < ATTEMPTS => {
                pause(PAUSE * tries.min(10));
                tries += 1;
            }
            other => return other,
        }
    }
}

/// `command.spawn()`, retried on `ETXTBSY`.
pub fn spawn(command: &mut Command) -> io::Result<Child> {
    retry_text_busy(|| command.spawn(), std::thread::sleep)
}

/// `command.output()`, retried on `ETXTBSY`.
pub fn output(command: &mut Command) -> io::Result<Output> {
    retry_text_busy(|| command.output(), std::thread::sleep)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn busy() -> io::Error {
        io::Error::from_raw_os_error(26)
    }

    #[test]
    fn errno_26_is_text_file_busy() {
        assert!(is_text_file_busy(&busy()));
        assert!(!is_text_file_busy(&io::Error::from(
            io::ErrorKind::NotFound
        )));
    }

    #[test]
    fn busy_is_retried_until_it_succeeds() {
        let mut calls = 0;
        let mut pauses = Vec::new();
        let got = retry_text_busy(
            || {
                calls += 1;
                if calls < 4 { Err(busy()) } else { Ok(calls) }
            },
            |d| pauses.push(d),
        );
        assert_eq!(got.expect("ok"), 4);
        assert_eq!(pauses.len(), 3);
        assert!(pauses.windows(2).all(|w| w[0] < w[1]), "{pauses:?}");
    }

    #[test]
    fn busy_forever_gives_up_with_the_busy_error() {
        let mut calls = 0;
        let got: io::Result<()> = retry_text_busy(
            || {
                calls += 1;
                Err(busy())
            },
            |_| {},
        );
        assert!(is_text_file_busy(&got.expect_err("err")));
        assert_eq!(calls, ATTEMPTS);
    }

    #[test]
    fn other_errors_are_not_retried() {
        let mut calls = 0;
        let got: io::Result<()> = retry_text_busy(
            || {
                calls += 1;
                Err(io::Error::from(io::ErrorKind::NotFound))
            },
            |_| panic!("no pause for another error"),
        );
        assert_eq!(got.expect_err("err").kind(), io::ErrorKind::NotFound);
        assert_eq!(calls, 1);
    }

    /// The reproduction: a thread writes an executable and runs it at once
    /// while sibling threads fork in a loop. Without the retry the run
    /// fails with ETXTBSY; with it every run succeeds.
    #[test]
    fn a_script_run_at_once_survives_a_forking_sibling() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = tempfile::tempdir().expect("dir");
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            for _ in 0..3 {
                s.spawn(|| {
                    while !stop.load(Ordering::Relaxed) {
                        let _ = Command::new("true").output();
                    }
                });
            }
            for i in 0..200 {
                let path = dir.path().join(format!("s{i}"));
                std::fs::write(&path, "#!/bin/sh\nexit 0\n").expect("write");
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                    .expect("chmod");
                let out = output(&mut Command::new(&path));
                assert!(out.expect("run").status.success());
            }
            stop.store(true, Ordering::Relaxed);
        });
    }
}
