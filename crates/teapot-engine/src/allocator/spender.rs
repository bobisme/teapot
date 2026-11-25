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

    /// Reads one verified, witness-checked ledger snapshot for a job lookup.
    ///
    /// # Errors
    ///
    /// The ledger or its witness could not be checked.
    fn ledger(&self, _loaded: &LoadedPass) -> Result<hallpass::LedgerView, hallpass::Error> {
        Err(hallpass::Error::Usage(
            "this spender reads no ledger".to_owned(),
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

    fn ledger(&self, loaded: &LoadedPass) -> Result<hallpass::LedgerView, hallpass::Error> {
        checked_ledger(loaded, &StateDir::from_env())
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

    fn ledger(&self, loaded: &LoadedPass) -> Result<hallpass::LedgerView, hallpass::Error> {
        checked_ledger(loaded, &self.0)
    }
}

fn checked_ledger(
    loaded: &LoadedPass,
    state: &StateDir,
) -> Result<hallpass::LedgerView, hallpass::Error> {
    let ledger = hallpass::read_ledger(loaded, state)?;
    let detail = match &ledger.witness {
        hallpass::WitnessStatus::Missing => Some(
            "the ledger has no witness in this state directory, so lost or rewound receipts cannot be excluded"
                .to_owned(),
        ),
        hallpass::WitnessStatus::NotChecked { reason } => Some(reason.clone()),
        hallpass::WitnessStatus::Fresh
        | hallpass::WitnessStatus::Matches
        | hallpass::WitnessStatus::Extended { .. } => None,
        _ => Some("the ledger witness status is not recognized; receipts cannot be trusted".to_owned()),
    };
    if let Some(detail) = detail {
        return Err(hallpass::Error::WitnessUnavailable {
            pass_id: loaded.pass.id.clone(),
            dir: state.path().ok().map(Path::to_owned),
            detail,
        });
    }
    Ok(ledger)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use hallpass::time::macros::datetime;

    use super::*;

    const PASS: &str = r#"format = 1
id = "missing-witness"
name = "missing witness"

[approval]
owner = "Owner"
reference = "test"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-02T00:00:00Z"
revoked = false

[[destination]]
label = "test"
address = "192.0.2.1"
protocol = "tcp"
ports = [80]

[ceilings]
requests = 2
"#;

    #[test]
    fn ledger_lookup_refuses_an_existing_ledger_without_its_witness() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let pass_path = tmp.path().join("engagement.pass.toml");
        std::fs::write(&pass_path, PASS).expect("pass");
        std::fs::set_permissions(&pass_path, std::fs::Permissions::from_mode(0o600)).expect("mode");
        let loaded = hallpass::load(&pass_path).expect("load");
        let original = StateDir::new(tmp.path().join("original-state"));
        let charges = [Charge {
            counter: "requests",
            amount: 1,
        }];
        let mut request = SpendChargesRequest::new(&charges);
        request.caller_ref = Some("teapot/project/job/nightly/0");
        request.require_new_ref = true;
        hallpass::spend_charges_in(
            &pass_path,
            &request,
            datetime!(2030-01-01 00:00:00 UTC),
            &original,
        )
        .expect("spend");

        let missing = StateDir::new(tmp.path().join("different-state"));
        let error =
            checked_ledger(&loaded, &missing).expect_err("missing witness must fail closed");
        match error {
            hallpass::Error::WitnessUnavailable { detail, .. } => {
                assert!(detail.contains("no witness"), "{detail}");
            }
            other => panic!("expected witness error, got {other}"),
        }
    }
}
