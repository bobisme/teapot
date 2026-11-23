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
//! bn-6e58: the same two make the dedicated debits of referenced sends
//! ([`Spender::spend_charges`]) and read their receipts back
//! ([`Spender::receipt`], read-only), with the same state directory.
//!
//! Owner: bn-ppz.

use std::path::Path;

/// The hallpass types a [`Spender`] takes and gives, so callers and tests
/// need no direct hallpass dependency.
pub use hallpass::evidence::ReceiptLookup;
use hallpass::time::OffsetDateTime;
pub use hallpass::{
    Charge, LoadedPass, SpendChargesOutcome, SpendChargesRequest, SpendOutcome, SpendRequest,
    StateDir,
};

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

    /// bn-6e58: one atomic debit (`hallpass::spend_charges`): a referenced
    /// send's unit, with its caller reference. The default refuses, for a
    /// spender made only for block spends.
    ///
    /// # Errors
    ///
    /// As [`Spender::spend`].
    fn spend_charges(
        &self,
        pass: &Path,
        request: &SpendChargesRequest<'_>,
        now: OffsetDateTime,
    ) -> Result<SpendChargesOutcome, hallpass::Error> {
        let _ = (pass, request, now);
        Err(hallpass::Error::Usage(
            "this spender makes no dedicated debits; nothing was recorded".to_owned(),
        ))
    }

    /// bn-6e58: the receipts of one caller reference in the pass's ledger
    /// (`hallpass::evidence::lookup_receipt`: shared locks, never spends),
    /// with this spender's state directory. The default refuses, like
    /// [`Spender::spend_charges`].
    ///
    /// # Errors
    ///
    /// hallpass's: the reference, the ledger or the witness could not be
    /// checked.
    fn receipt(
        &self,
        loaded: &LoadedPass,
        reference: &str,
    ) -> Result<ReceiptLookup, hallpass::Error> {
        let _ = (loaded, reference);
        Err(hallpass::Error::Usage(
            "this spender reads no receipts".to_owned(),
        ))
    }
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

    fn spend_charges(
        &self,
        pass: &Path,
        request: &SpendChargesRequest<'_>,
        now: OffsetDateTime,
    ) -> Result<SpendChargesOutcome, hallpass::Error> {
        hallpass::spend_charges(pass, request, now)
    }

    fn receipt(
        &self,
        loaded: &LoadedPass,
        reference: &str,
    ) -> Result<ReceiptLookup, hallpass::Error> {
        hallpass::evidence::lookup_receipt(loaded, &StateDir::from_env(), reference)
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

    fn spend_charges(
        &self,
        pass: &Path,
        request: &SpendChargesRequest<'_>,
        now: OffsetDateTime,
    ) -> Result<SpendChargesOutcome, hallpass::Error> {
        hallpass::spend_charges_in(pass, request, now, &self.0)
    }

    fn receipt(
        &self,
        loaded: &LoadedPass,
        reference: &str,
    ) -> Result<ReceiptLookup, hallpass::Error> {
        hallpass::evidence::lookup_receipt(loaded, &self.0, reference)
    }
}
