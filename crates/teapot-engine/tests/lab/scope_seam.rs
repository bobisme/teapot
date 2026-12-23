//! bn-1wv04: a scope change that comes while a stream is in the write of a
//! request's first byte: too late for the scope decision before that write,
//! and before the byte is out. The scope's lock orders the two.

use std::sync::{Mutex, mpsc};
use std::time::Duration;

use teapot_core::scope::Scope;
use teapot_engine::gate::scope::ScopeSnapshot;

/// How long the write waits for `ScopeSnapshot::replace` to return.
const HELD: Duration = Duration::from_millis(200);
/// A `replace` that has not returned by then never does.
const STUCK: Duration = Duration::from_secs(20);

/// How long a whole test may take: a deadlock fails it then.
const BOUND: Duration = Duration::from_secs(60);

/// Runs `test` on a thread of its own, for at most [`BOUND`].
#[track_caller]
pub fn bounded_test(test: impl FnOnce() + Send + 'static) {
    let (done, ended) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        test();
        let _ = done.send(());
    });
    assert_ne!(
        ended.recv_timeout(BOUND),
        Err(mpsc::RecvTimeoutError::Timeout),
        "a deadlock: the test did not end within {BOUND:?}"
    );
    if let Err(failed) = thread.join() {
        std::panic::resume_unwind(failed);
    }
}

/// The change, once armed, and what became of it.
#[derive(Default)]
pub struct WriteSeam {
    armed: Mutex<Option<(ScopeSnapshot, Scope)>>,
    came: Mutex<Option<Came>>,
}

struct Came {
    before_the_write: bool,
    returned: mpsc::Receiver<()>,
}

impl WriteSeam {
    /// The next write changes `scope` to `next`.
    pub fn arm(&self, scope: ScopeSnapshot, next: Scope) {
        *self.armed.lock().expect("seam") = Some((scope, next));
    }

    /// One write poll of a stream. The change is made on another thread, as
    /// a command's is.
    pub fn write<T>(&self, write: impl FnOnce() -> T) -> T {
        let armed = self.armed.lock().expect("seam").take();
        let Some((scope, next)) = armed else {
            return write();
        };
        let (done, returned) = mpsc::channel();
        std::thread::spawn(move || {
            scope.replace(next);
            let _ = done.send(());
        });
        let before_the_write = returned.recv_timeout(HELD).is_ok();
        let out = write();
        *self.came.lock().expect("seam") = Some(Came {
            before_the_write,
            returned,
        });
        out
    }

    /// Asserts that the change waited for the write, then returned.
    #[track_caller]
    pub fn assert_waited(&self) {
        let came = self.came.lock().expect("seam").take();
        let came = came.expect("the change came in a write");
        assert!(
            !came.before_the_write,
            "`replace` returned before the request's first byte was written"
        );
        came.returned
            .recv_timeout(STUCK)
            .expect("`replace` returns once the write is over");
    }
}
