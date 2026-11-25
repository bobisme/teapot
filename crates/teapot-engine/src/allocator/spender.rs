//! The [`Spender`] trait: one hallpass spend, the slow, locking call the
//! allocator makes once per block.
//!
//! Production uses [`HallpassSpender`], which calls `hallpass::spend`: the
//! witness goes under the state directory the environment names
//! (`$XDG_STATE_HOME/hallpass`, else `~/.local/state/hallpass`). Callers can
//! choose a directory with [`StateDirSpender`], so tests can use a temporary
//! [`StateDir`]. Both go to the ledger beside the pass.
//!
//! bn-6e58: the same two make the dedicated debits of referenced sends
//! ([`Spender::spend_charges`]) and read their receipts back
//! ([`Spender::receipt`], read-only), with the same state directory. bn-34h6
//! also exposes one all-or-none batch of those units
//! ([`Spender::spend_charges_batch`]) for compound jobs.
//!
//! Owner: bn-ppz.

use std::path::Path;

/// The hallpass types a [`Spender`] takes and gives, so callers and tests
/// need no direct hallpass dependency.
pub use hallpass::evidence::ReceiptLookup;
use hallpass::time::OffsetDateTime;
pub use hallpass::{
    Charge, LoadedPass, SpendChargesBatchOutcome, SpendChargesBatchRequest,
    SpendChargesBatchUnitOutcome, SpendChargesOutcome, SpendChargesRequest, SpendOutcome,
    SpendRequest, StateDir,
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

    /// bn-34h6: all-or-none reservation of distinct referenced one-unit
    /// debits for a compound job. The default refuses, for a spender made
    /// only for scalar block spends.
    ///
    /// # Errors
    ///
    /// As [`Spender::spend`].
    fn spend_charges_batch(
        &self,
        pass: &Path,
        request: &SpendChargesBatchRequest<'_>,
        now: OffsetDateTime,
    ) -> Result<SpendChargesBatchOutcome, hallpass::Error> {
        let _ = (pass, request, now);
        Err(hallpass::Error::Usage(
            "this spender makes no compound dedicated debits; nothing was recorded".to_owned(),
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

    fn spend_charges_batch(
        &self,
        pass: &Path,
        request: &SpendChargesBatchRequest<'_>,
        now: OffsetDateTime,
    ) -> Result<SpendChargesBatchOutcome, hallpass::Error> {
        hallpass::spend_charges_batch(pass, request, now)
    }

    fn receipt(
        &self,
        loaded: &LoadedPass,
        reference: &str,
    ) -> Result<ReceiptLookup, hallpass::Error> {
        hallpass::evidence::lookup_receipt(loaded, &StateDir::from_env(), reference)
    }
}

/// Hallpass accounting with the witness and lock in the given state directory
/// (the `hallpass` directory itself).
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

    fn spend_charges_batch(
        &self,
        pass: &Path,
        request: &SpendChargesBatchRequest<'_>,
        now: OffsetDateTime,
    ) -> Result<SpendChargesBatchOutcome, hallpass::Error> {
        hallpass::spend_charges_batch_in(pass, request, now, &self.0)
    }

    fn receipt(
        &self,
        loaded: &LoadedPass,
        reference: &str,
    ) -> Result<ReceiptLookup, hallpass::Error> {
        hallpass::evidence::lookup_receipt(loaded, &self.0, reference)
    }
}
