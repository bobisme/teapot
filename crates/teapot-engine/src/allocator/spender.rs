//! The [`Spender`] trait: one hallpass spend, the slow, locking call the
//! allocator makes once per block.
//!
//! Production uses [`HallpassSpender`], which calls `hallpass::spend`: the
//! witness goes under the state directory the environment names
//! (`$XDG_STATE_HOME/hallpass`, else `~/.local/state/hallpass`). Tests use
//! [`StateDirSpender`], which calls `hallpass::spend_in` with a temporary
//! [`StateDir`], so no test writes into the user's own state directory.
//! Both go to the real ledger beside the pass.
//!
//! Owner: bn-ppz.

use std::path::Path;

use hallpass::time::OffsetDateTime;
/// The hallpass types a [`Spender`] takes and gives, so callers and tests
/// need no direct hallpass dependency.
pub use hallpass::{SpendOutcome, SpendRequest, StateDir};

/// One hallpass spend (`hallpass::spend` or `hallpass::spend_in`).
///
/// The call locks the witness and the ledger, re-reads the pass, verifies
/// the whole ledger and syncs: milliseconds, so the allocator only ever makes
/// it on the spend thread ([`super::thread`]), never on an async worker.
pub trait Spender: std::fmt::Debug + Send + Sync + 'static {
    /// Records `request` against the pass at `pass` at `now`, or refuses it
    /// (a refusal is `Ok` with [`SpendOutcome::refusal`] set and nothing
    /// recorded).
    ///
    /// # Errors
    ///
    /// Anything that prevents a sure decision (hallpass's [`hallpass::Error`]).
    fn spend(
        &self,
        pass: &Path,
        request: &SpendRequest<'_>,
        now: OffsetDateTime,
    ) -> Result<SpendOutcome, hallpass::Error>;
}

/// Production: `hallpass::spend`, with the witness in the state directory
/// the environment names.
#[derive(Debug, Clone, Copy, Default)]
pub struct HallpassSpender;

impl Spender for HallpassSpender {
    fn spend(
        &self,
        pass: &Path,
        request: &SpendRequest<'_>,
        now: OffsetDateTime,
    ) -> Result<SpendOutcome, hallpass::Error> {
        hallpass::spend(pass, request, now)
    }
}

/// `hallpass::spend_in` with the witness in a given state directory (the
/// `hallpass` directory itself): for tests, which never touch the user's
/// own state directory.
#[derive(Debug, Clone)]
pub struct StateDirSpender(pub StateDir);

impl Spender for StateDirSpender {
    fn spend(
        &self,
        pass: &Path,
        request: &SpendRequest<'_>,
        now: OffsetDateTime,
    ) -> Result<SpendOutcome, hallpass::Error> {
        hallpass::spend_in(pass, request, now, &self.0)
    }
}
