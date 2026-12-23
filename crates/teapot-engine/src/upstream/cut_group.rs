//! Requests that one event ends together (bn-20hlw).
//!
//! One task can carry several requests: an HTTP/2 client connection its
//! streams, `t.http.send_all` its batch. When the connection closes, or the
//! task is cancelled or dropped, all of them end, one after the other. In
//! the `impersonate` transport the first to end frees its host's turn, and
//! the next in line would be sent, only to be cut a moment later.
//!
//! So the task runs in a [`CutGroup`] ([`CutGroup::run`]). A request made in
//! it joins the group when it is dispatched, and the group's end decides
//! every member's cancellation before any member is cut: one not started
//! yet never starts. The end wakes nobody and cuts nothing in flight; each
//! request's own end does that, as before.
//!
//! The requests of a job are not in one task; its end has the same step on
//! their stop tickets (`StopController::withdraw_job`).

use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use asupersync::Cx;

use crate::stop::DispatchCancel;
use crate::stream::ClientGone;

thread_local! {
    /// The group of the task this thread is polling, if any.
    static CURRENT: RefCell<Option<CutGroup>> = const { RefCell::new(None) };
}

/// Why a group ended: what its requests are told ([`CutGroup::current_cut`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupEnd {
    /// The client's connection is over.
    ClientGone,
    /// The browser's sandbox gate cut the connection.
    GateCut,
    /// The task was cancelled, or is over.
    TaskOver,
}

#[derive(Default)]
struct State {
    /// The first end stays.
    ended: Option<GroupEnd>,
    members: Vec<Weak<dyn DispatchCancel>>,
}

/// The group (module docs). Clones are the same group.
#[derive(Clone, Default)]
pub struct CutGroup(Arc<Mutex<State>>);

/// Ends the group when dropped: declared after the task's future, so that it
/// drops before the requests in that future.
struct EndOnDrop<'a>(&'a CutGroup);

impl Drop for EndOnDrop<'_> {
    fn drop(&mut self) {
        self.0.end(GroupEnd::TaskOver);
    }
}

/// Restores the thread's previous group, also when the poll panics.
struct Restore(Option<CutGroup>);

impl Drop for Restore {
    fn drop(&mut self) {
        CURRENT.set(self.0.take());
    }
}

impl CutGroup {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// From now on no member starts, nor does one that joins later. Call it
    /// before the first member is cut.
    pub fn end(&self, why: GroupEnd) {
        let mut state = self.lock();
        state.ended.get_or_insert(why);
        for member in std::mem::take(&mut state.members) {
            if let Some(member) = member.upgrade() {
                let _ = member.cancel_dispatch();
            }
        }
    }

    /// Runs `fut` with this as its group. The group ends when the task is
    /// cancelled (before `fut` can see that), and when `fut` is done or
    /// dropped.
    pub async fn run<Caps, F: Future>(&self, cx: &Cx<Caps>, fut: F) -> F::Output {
        let mut fut = pin!(fut);
        let _end = EndOnDrop(self);
        poll_fn(|task| {
            if cx.is_cancel_requested() {
                self.end(GroupEnd::TaskOver);
            }
            let _restore = Restore(CURRENT.replace(Some(self.clone())));
            fut.as_mut().poll(task)
        })
        .await
    }

    /// Adds `member` to the group of the task this thread is polling, if it
    /// has one. In a group that has ended it is cancelled at once.
    #[cfg(any(test, feature = "impersonate"))]
    pub fn join_current(member: &Arc<dyn DispatchCancel>) {
        let Some(group) = CURRENT.with_borrow(Clone::clone) else {
            return;
        };
        let mut state = group.lock();
        if state.ended.is_some() {
            let _ = member.cancel_dispatch();
        } else {
            // A long HTTP/2 connection keeps no entry per finished request.
            state.members.retain(|member| member.strong_count() > 0);
            state.members.push(Arc::downgrade(member));
        }
    }

    /// How the group of the task this thread is polling ended, if it has:
    /// a request that failed unsent in it was cut by that end. Said as the
    /// client's own end would be, the gate's refusal noted with it.
    pub fn current_cut() -> Option<ClientGone> {
        let ended = CURRENT.with_borrow(|group| group.as_ref()?.lock().ended)?;
        Some(match ended {
            GroupEnd::ClientGone => ClientGone::Failed,
            GroupEnd::GateCut => {
                let _ = crate::browser::gate::refusal();
                ClientGone::Failed
            }
            GroupEnd::TaskOver => ClientGone::Cancelled,
        })
    }
}

/// Runs `fut`, a fiber's work, and polls it again when the fiber is
/// cancelled. A cancelled task is polled by the runtime, but its fibers only
/// if they asked: a request that waits on the `impersonate` transport alone
/// would not see the cancel until its own deadline.
pub async fn polled_on_cancel<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    // Inside the fiber, so this is the fiber's own context.
    let cx = Cx::current();
    let mut cancelled = pin!(async {
        match &cx {
            Some(cx) => cx.cancelled().await,
            None => std::future::pending().await,
        }
    });
    let mut seen = false;
    poll_fn(|task| {
        seen = seen || cancelled.as_mut().poll(task).is_ready();
        fut.as_mut().poll(task)
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use super::*;

    /// A request: it notes its cancellation, and its own end (its drop).
    struct Member {
        name: usize,
        handle: Arc<dyn DispatchCancel>,
        steps: Steps,
    }

    type Steps = Arc<Mutex<Vec<(&'static str, usize)>>>;

    struct Handle(usize, Steps);

    impl DispatchCancel for Handle {
        fn cancel_dispatch(&self) -> bool {
            self.1.lock().expect("steps").push(("cancel", self.0));
            false
        }

        fn wake_dispatch(&self) {
            self.1.lock().expect("steps").push(("wake", self.0));
        }
    }

    impl Member {
        fn new(name: usize, steps: &Steps) -> Self {
            let handle: Arc<dyn DispatchCancel> = Arc::new(Handle(name, Arc::clone(steps)));
            CutGroup::join_current(&handle);
            Self {
                name,
                handle,
                steps: Arc::clone(steps),
            }
        }
    }

    impl Drop for Member {
        fn drop(&mut self) {
            self.steps.lock().expect("steps").push(("cut", self.name));
        }
    }

    async fn two_members(steps: Steps) {
        let _members = [Member::new(0, &steps), Member::new(1, &steps)];
        std::future::pending::<()>().await;
    }

    const CANCELLED_THEN_CUT: [(&str, usize); 4] =
        [("cancel", 0), ("cancel", 1), ("cut", 0), ("cut", 1)];

    #[test]
    fn a_dropped_task_cancels_every_request_before_it_cuts_one() {
        let (steps, cx) = (Steps::default(), Cx::detached_cancel_context());
        let group = CutGroup::default();
        let mut task = Box::pin(group.run(&cx, two_members(Arc::clone(&steps))));
        let mut context = Context::from_waker(Waker::noop());
        assert_eq!(task.as_mut().poll(&mut context), Poll::Pending);
        assert!(steps.lock().expect("steps").is_empty());
        drop(task);
        assert_eq!(*steps.lock().expect("steps"), CANCELLED_THEN_CUT);
        assert_eq!(CutGroup::current_cut(), None, "no group outside the task");
    }

    #[test]
    fn a_request_that_joins_an_ended_group_never_starts() {
        let (steps, cx) = (Steps::default(), Cx::detached_cancel_context());
        let group = CutGroup::default();
        group.end(GroupEnd::ClientGone);
        group.end(GroupEnd::TaskOver);
        let mut task = Box::pin(group.run(&cx, async {
            let late = Member::new(7, &steps);
            assert_eq!(
                CutGroup::current_cut(),
                Some(ClientGone::Failed),
                "the first end"
            );
            assert_eq!(*steps.lock().expect("steps"), [("cancel", 7)]);
            drop(late);
        }));
        let mut context = Context::from_waker(Waker::noop());
        assert!(task.as_mut().poll(&mut context).is_ready());
    }

    #[test]
    fn a_finished_request_leaves_no_entry_behind() {
        let (steps, cx) = (Steps::default(), Cx::detached_cancel_context());
        let group = CutGroup::default();
        let mut task = Box::pin(group.run(&cx, async {
            for name in 0..100 {
                let member = Member::new(name, &steps);
                assert_eq!(Arc::strong_count(&member.handle), 1);
                // Seen from inside: the group's end empties the list.
                assert_eq!(group.lock().members.len(), 1, "after {name} requests");
            }
        }));
        let mut context = Context::from_waker(Waker::noop());
        assert!(task.as_mut().poll(&mut context).is_ready());
        let steps = steps.lock().expect("steps");
        assert!(steps.iter().all(|(step, _)| *step == "cut"));
        drop(steps);
    }
}
