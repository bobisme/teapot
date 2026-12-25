//! Shared receipt checks for live and offline lookups.

use std::path::{Path, PathBuf};

use crate::enforce::broker::{Broker, LedgerEvidence};
use crate::gate::load::PassSnapshot;
use teapot_store::config::Config;
use teapot_store::config::pass::Pass as PassConfig;
use teapot_store::project::ProjectDir;

use super::Spender;

pub enum Evidence<'a> {
    Local(&'a dyn Spender),
    /// With no engine: also the pass the project has now, for a charge made
    /// before the project moved (bn-37n0h).
    Project(&'a dyn Spender, Option<PathBuf>),
    Broker(&'a Broker),
}

pub enum EvidencePass {
    Local(hallpass::LoadedPass),
    Broker(PassSnapshot),
}

impl EvidencePass {
    /// Where the pass was read, when that is known here.
    pub fn path(&self) -> Option<&Path> {
        match self {
            Self::Local(loaded) => Some(&loaded.path),
            Self::Broker(_) => None,
        }
    }

    pub fn id(&self) -> &str {
        match self {
            Self::Local(loaded) => &loaded.pass.id,
            Self::Broker(loaded) => &loaded.pass.id,
        }
    }
}

impl<'a> Evidence<'a> {
    /// For a command that runs with no engine in `project`.
    pub fn offline(spender: &'a dyn Spender, project: Option<&ProjectDir>) -> Self {
        let own = project.and_then(|dir| {
            let config = Config::load(&dir.config_path()).ok()?;
            let pass = config.section::<PassConfig>().ok()?;
            Some(dir.root().join(pass.path?))
        });
        Self::Project(spender, own)
    }

    pub fn new(spender: &'a dyn Spender, broker: Option<&'a Broker>) -> Self {
        broker.map_or(Self::Local(spender), Self::Broker)
    }

    /// Loads the pass `id` that was at `path` when it was charged. Another
    /// pass that is there now is returned as it is.
    pub fn load(&self, path: &Path, id: &str) -> Result<EvidencePass, hallpass::Error> {
        match self {
            Self::Local(_) => hallpass::load(path).map(EvidencePass::Local),
            Self::Project(_, own) => {
                let recorded = hallpass::load(path);
                if recorded.as_ref().is_ok_and(|loaded| loaded.pass.id == id) {
                    return recorded.map(EvidencePass::Local);
                }
                // hallpass's witness still judges the ledger beside it.
                own.as_ref()
                    .and_then(|own| hallpass::load(own).ok())
                    .filter(|loaded| loaded.pass.id == id)
                    .map_or(recorded, Ok)
                    .map(EvidencePass::Local)
            }
            Self::Broker(broker) => broker.load(path).map(EvidencePass::Broker),
        }
    }

    pub fn receipt(
        &self,
        pass: &EvidencePass,
        reference: &str,
    ) -> Result<hallpass::evidence::ReceiptLookup, hallpass::Error> {
        match (self, pass) {
            (Self::Local(spender) | Self::Project(spender, _), EvidencePass::Local(loaded)) => {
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
            (Self::Local(spender) | Self::Project(spender, _), EvidencePass::Local(loaded)) => {
                spender.ledger(loaded)
            }
            (Self::Broker(broker), EvidencePass::Broker(loaded)) => broker.ledger(loaded),
            _ => Err(hallpass::Error::Usage(
                "pass and accounting source differ".to_owned(),
            )),
        }
    }
}
