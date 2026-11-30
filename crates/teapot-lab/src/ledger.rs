//! What a pass's ledger has recorded, read the way hallpass 0.1 `tally` did:
//! the ledger beside the pass, verified line by line, without its witness.
//!
//! hallpass 0.2.0 reads a ledger only through `Hallpass::ledger`, which also
//! compares it with the witness in a state directory. Tests point it at a
//! state directory that does not exist, so the witness is reported missing
//! (not an error) and nothing is written: the tally is the ledger's own.

use std::path::Path;

/// The ledger's totals for the pass at `pass` (zero for a pass with no
/// ledger yet).
///
/// # Errors
///
/// hallpass's: the pass or the ledger could not be read or verified.
pub fn tally(pass: &Path) -> Result<hallpass::Tally, hallpass::Error> {
    let no_witness = pass.with_file_name(".teapot-lab-no-witness-state");
    hallpass::Hallpass::open(pass)
        .state_dir(hallpass::StateDir::new(no_witness))
        .ledger()
        .map(|ledger| ledger.tally)
}

/// [`tally`]'s total for `counter`, or `None` when the ledger does not read.
#[must_use]
pub fn spent(pass: &Path, counter: &str) -> Option<u64> {
    tally(pass).ok().map(|tally| tally.spent(counter))
}
