//! One read transaction for the store reads of a page (bn-2ydc8, after
//! bn-3paoq).
//!
//! A command that builds one reply from several store reads (a count, then
//! the rows, then a mark for each row) must read them all at one point of
//! the database. The reads on their own are autocommit: each sees the store at
//! its own time, and a writer that commits between two of them (the site-map
//! follower, the passive follower, a scan raising findings) makes the reply
//! disagree with itself: a total that does not match the rows, a name that is
//! on neither side of a move, a host with no rows.
//!
//! [`read`] runs a body in one deferred read transaction of the connection:
//! the first read pins the snapshot, and every later read of the body sees
//! it. The body gets the transaction as a `&Connection`, so the store
//! functions take it as they take any connection.
//!
//! # What does not go in the body
//!
//! A read that opens a transaction of its own cannot nest in the snapshot.
//! `FlowReader` calls (`list`, `id_in_scope`, the flow-body reads) are that:
//! they run after the snapshot is dropped, or, where they come between the
//! snapshot's reads (`sitemap show --filter` asks about a flow for each
//! node), on a reader of their own. Flows are appended and never move, so a
//! flow read at its own time cannot make the page disagree with itself the
//! way the follower's tables can.
//!
//! # The test hook
//!
//! A test that wants a writer's commit between two reads of a page calls
//! [`hook::set`] with it; the command calls [`between_reads`] at the point
//! the commit must land (after the reads that came first, before the ones
//! that should not see it). Outside tests the call is nothing.

use teapot_api::registry::CommandError;
use teapot_store::annotate::Connection;

/// Runs `body` with every read of it in one snapshot of `conn`.
///
/// `conn` is an `open_read` connection with no transaction open: the
/// snapshot is a transaction of its own, which cannot nest. The transaction
/// ends, rolled back, when the body returns.
///
/// # Errors
///
/// What the body returns, or a system error when the transaction cannot
/// begin.
pub fn read<T>(
    conn: &Connection,
    body: impl FnOnce(&Connection) -> Result<T, CommandError>,
) -> Result<T, CommandError> {
    let snapshot = conn.unchecked_transaction().map_err(|e| {
        CommandError::system(
            "store-unreadable",
            format!("beginning a read snapshot: {e}"),
        )
        .with_fix("teapot projects verify")
    })?;
    body(&snapshot)
}

/// The point of a page's reads where a writer's commit can land: nothing,
/// except in a test that set a [`hook`].
#[cfg(test)]
pub fn between_reads() {
    hook::run();
}

/// The point of a page's reads where a writer's commit can land: nothing,
/// except in a test that set a [`hook`].
#[cfg(not(test))]
#[inline]
pub const fn between_reads() {}

/// The writer's commit a test puts between two reads.
#[cfg(test)]
pub mod hook {
    use std::cell::RefCell;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
    }

    /// Takes the hook away when it goes out of scope, so a test that fails
    /// does not leave it for the next one on the thread.
    pub struct Set;

    impl Drop for Set {
        fn drop(&mut self) {
            HOOK.with(|h| *h.borrow_mut() = None);
        }
    }

    /// Sets the hook the next [`super::between_reads`] calls run, on this
    /// thread, until the returned guard is dropped. The hook is called at
    /// every such point, so one that must commit once takes its state out
    /// on the first call.
    pub fn set(hook: impl FnMut() + 'static) -> Set {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
        Set
    }

    /// Takes the hook away now, for a test that reads again without it.
    pub fn clear() {
        HOOK.with(|h| *h.borrow_mut() = None);
    }

    pub(super) fn run() {
        HOOK.with(|h| {
            if let Some(hook) = h.borrow_mut().as_mut() {
                hook();
            }
        });
    }
}
