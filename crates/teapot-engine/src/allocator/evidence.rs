//! Shared receipt checks for live and offline lookups.

use std::path::Path;

use crate::enforce::broker::{Broker, LedgerDebit, LedgerEvidence};
use crate::gate::load::PassSnapshot;

use super::Spender;

pub enum Evidence<'a> {
    Local(&'a dyn Spender),
    Broker(&'a Broker),
}

pub enum EvidencePass {
    Local(hallpass::LoadedPass),
    Broker(PassSnapshot),
}

impl EvidencePass {
    pub fn id(&self) -> &str {
        match self {
            Self::Local(loaded) => &loaded.pass.id,
            Self::Broker(loaded) => &loaded.pass.id,
        }
    }
}

impl<'a> Evidence<'a> {
    pub fn new(spender: &'a dyn Spender, broker: Option<&'a Broker>) -> Self {
        broker.map_or(Self::Local(spender), Self::Broker)
    }

    pub fn load(&self, path: &Path) -> Result<EvidencePass, hallpass::Error> {
        match self {
            Self::Local(_) => hallpass::load(path).map(EvidencePass::Local),
            Self::Broker(broker) => broker.load(path).map(EvidencePass::Broker),
        }
    }

    pub fn receipt(
        &self,
        pass: &EvidencePass,
        reference: &str,
    ) -> Result<hallpass::evidence::ReceiptLookup, hallpass::Error> {
        match (self, pass) {
            (Self::Local(spender), EvidencePass::Local(loaded)) => {
                spender.receipt(loaded, reference)
            }
            (Self::Broker(broker), EvidencePass::Broker(loaded)) => {
                broker.receipt(loaded, reference)
            }
            _ => Err(hallpass::Error::Usage(
                "pass and accounting source differ".to_owned(),
            )),
        }
    }

    pub fn ledger(&self, pass: &EvidencePass) -> Result<LedgerEvidence, hallpass::Error> {
        match (self, pass) {
            (Self::Local(spender), EvidencePass::Local(loaded)) => {
                spender.ledger(loaded).map(|ledger| LedgerEvidence {
                    debits: ledger
                        .debits
                        .into_iter()
                        .map(|debit| LedgerDebit {
                            seq: debit.seq,
                            time: debit.time,
                            charges: debit.charges,
                            digest: debit.digest.to_string(),
                            receipt: debit.receipt,
                        })
                        .collect(),
                    reconciliations: ledger
                        .reconciliations
                        .into_iter()
                        .map(|row| row.references)
                        .collect(),
                    unreconciled_adoption: ledger.unreconciled_adoption,
                })
            }
            (Self::Broker(broker), EvidencePass::Broker(loaded)) => broker.ledger(loaded),
            _ => Err(hallpass::Error::Usage(
                "pass and accounting source differ".to_owned(),
            )),
        }
    }
}
