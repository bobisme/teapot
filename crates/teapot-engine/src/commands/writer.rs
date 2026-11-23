//! Runs the synchronous part of a command mutation when it spans the
//! writer, files or a live I/O gate. The engine owns one worker.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use asupersync::Cx;
use asupersync::channel::oneshot;
use teapot_api::registry::{CommandError, reason};

const MAX_PENDING: usize = 8;
type Job = Box<dyn FnOnce() + Send>;

struct Pending {
    key: Arc<()>,
    job: Job,
}

#[derive(Default)]
struct State {
    pending: VecDeque<Pending>,
    closed: bool,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    work: Condvar,
}

#[derive(Clone, Default)]
pub struct Mutations(Arc<Shared>);

impl std::fmt::Debug for Mutations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mutations").finish_non_exhaustive()
    }
}

/// Removes work the worker has yet to claim when the caller goes away.
struct Queued {
    shared: Arc<Shared>,
    key: Arc<()>,
}

impl Drop for Queued {
    fn drop(&mut self) {
        let removed = {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state
                .pending
                .iter()
                .position(|p| Arc::ptr_eq(&p.key, &self.key))
                .and_then(|index| state.pending.remove(index))
        };
        drop(removed);
    }
}

pub fn current_cx() -> Result<Cx, CommandError> {
    Cx::current()
        .ok_or_else(|| CommandError::system(reason::INTERNAL, "the command has no runtime context"))
}

fn cancelled() -> CommandError {
    CommandError::system("engine-stopping", "the command mutation was cancelled")
}

impl Mutations {
    pub(crate) async fn run<R: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<R, CommandError> + Send + 'static,
    ) -> Result<R, CommandError> {
        let cx = current_cx()?;
        cx.checkpoint().map_err(|_| cancelled())?;
        let (tx, mut rx) = oneshot::channel();
        let key = Arc::new(());
        let owner = cx.clone();
        {
            let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.closed {
                return Err(cancelled());
            }
            if state.pending.len() >= MAX_PENDING {
                return Err(CommandError::system(
                    "writer-busy",
                    "the command mutation queue is full; try again",
                ));
            }
            state.pending.push_back(Pending {
                key: Arc::clone(&key),
                job: Box::new(move || {
                    // Once work starts, it completes its writes and publishes
                    // live state even if the caller drops the reply.
                    let result = owner
                        .checkpoint()
                        .map_err(|_| cancelled())
                        .and_then(|()| work());
                    let _ = tx.send_blocking(result);
                }),
            });
        }
        let _queued = Queued {
            shared: Arc::clone(&self.0),
            key,
        };
        self.0.work.notify_one();
        rx.recv(&cx).await.map_err(|e| match e {
            oneshot::RecvError::Cancelled => cancelled(),
            _ => CommandError::system(
                reason::INTERNAL,
                "the command mutation worker did not reply",
            ),
        })?
    }
}

/// Engine-caller ownership of the mutation worker's shutdown and join.
pub struct Worker {
    shared: Arc<Shared>,
    join: Option<JoinHandle<()>>,
}

impl Worker {
    pub(crate) fn start() -> io::Result<(Self, Mutations)> {
        let mutations = Mutations::default();
        let shared = Arc::clone(&mutations.0);
        let theirs = Arc::clone(&shared);
        let join = thread::Builder::new()
            .name("teapot-command-writes".to_owned())
            .spawn(move || Self::serve(&theirs))?;
        Ok((
            Self {
                shared,
                join: Some(join),
            },
            mutations,
        ))
    }

    fn serve(shared: &Shared) {
        loop {
            let pending = {
                let state = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
                shared
                    .work
                    .wait_while(state, |s| s.pending.is_empty() && !s.closed)
                    .unwrap_or_else(PoisonError::into_inner)
                    .pending
                    .pop_front()
            };
            let Some(pending) = pending else {
                return;
            };
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(pending.job)).is_err() {
                tracing::error!("a command mutation panicked");
            }
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let pending = {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.closed = true;
            std::mem::take(&mut state.pending)
        };
        drop(pending);
        self.shared.work.notify_one();
        if let Some(join) = self.join.take()
            && join.join().is_err()
        {
            tracing::error!("the command mutation worker panicked");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{Future, poll_fn};
    use std::sync::mpsc;
    use std::task::Poll;
    use std::time::Duration;

    const GUARD: Duration = Duration::from_secs(30);

    struct Dropped(mpsc::Sender<()>);

    impl Drop for Dropped {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    #[test]
    fn a_held_mutation_leaves_one_runtime_worker_free_and_drops_cancelled_work() {
        let (worker, mutations) = Worker::start().expect("mutation worker");
        let runtime =
            crate::runtime::build(crate::runtime::RuntimeSettings::new(1)).expect("runtime");
        runtime.runtime.block_on(async {
            let cx = Cx::current().expect("root context");
            let (entered, running) = mpsc::channel();
            let (release, held) = mpsc::channel();
            let (completed, committed) = mpsc::channel();
            let writes = mutations.clone();
            let mut first = cx
                .spawn(move |_| async move {
                    writes
                        .run(move || {
                            entered.send(()).expect("signal started");
                            held.recv_timeout(GUARD).expect("release started mutation");
                            completed.send(()).expect("publish the finished mutation");
                            Ok(())
                        })
                        .await
                })
                .expect("submit first");
            running.recv_timeout(GUARD).expect("the mutation started");

            let (dropped, discarded) = mpsc::channel();
            let capture = Dropped(dropped);
            let mut second = cx
                .spawn(move |_| async move {
                    let mut queued = Box::pin(mutations.run::<()>(move || {
                        drop(capture);
                        panic!("a cancelled mutation ran");
                    }));
                    poll_fn(|cx| {
                        assert!(queued.as_mut().poll(cx).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                    drop(queued);
                })
                .expect("submit second");
            // The only runtime worker polled the second submission and ran
            // its destructor while the first mutation was held.
            discarded
                .recv_timeout(GUARD)
                .expect("queued capture released");
            second.join(&cx).await.expect("second made progress");
            first.abort();
            let _ = first.join(&cx).await;
            release.send(()).expect("release first");
            committed
                .recv_timeout(GUARD)
                .expect("the started mutation finished");
        });
        drop(worker);
    }
}
