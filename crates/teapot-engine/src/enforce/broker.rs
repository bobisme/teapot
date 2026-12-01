//! The host-owned pass and ledger exposed by Playpen's pass-broker-v1.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use hallpass::{Digest, Pass};

use crate::gate::load::PassSnapshot;
use serde::Deserialize;
use serde_json::{Value, json};
use teapot_core::dirs::Env;

pub const PROTOCOL: &str = "pass-broker-v1";
/// The git commit of the hallpass crate teapot is built with; playpen's
/// `version --json` must report the same one. The test
/// `hallpass_revision_is_the_built_crates_commit` keeps it in step with
/// `Cargo.lock`.
pub const HALLPASS_REVISION: &str = "c49daca22181193d5b0299a6767336c96d3707f8";
const SOCKET_ENV: &str = "PLAYPEN_PASS_BROKER";
const MAX_REQUEST: usize = 1024 * 1024;
const MAX_REPLY: u64 = 64 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Broker {
    socket: PathBuf,
    pass: PathBuf,
}

#[derive(Deserialize)]
struct Identity {
    hallpass_revision: String,
    capabilities: Vec<String>,
}

#[derive(Deserialize)]
struct Hello {
    protocol: String,
    file: PathBuf,
    #[serde(flatten)]
    identity: Identity,
}

#[derive(Deserialize)]
struct PassReply {
    file: PathBuf,
    text: String,
    digest: String,
    pass_id: String,
    stopping: bool,
    withdrawn: Option<Value>,
}

impl Identity {
    fn has(&self, capability: &str) -> bool {
        self.capabilities.iter().any(|name| name == capability)
    }

    fn revision_matches(&self) -> bool {
        self.hallpass_revision == HALLPASS_REVISION
    }
}

pub fn supports_version(text: &str) -> bool {
    serde_json::from_str::<Identity>(text)
        .is_ok_and(|identity| identity.revision_matches() && identity.has(PROTOCOL))
}

impl Broker {
    pub fn connect(env: &Env, pass: &Path) -> Result<Self, hallpass::Error> {
        let socket = env
            .get(SOCKET_ENV)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .ok_or_else(|| hallpass::Error::Io {
                path: pass.to_owned(),
                message: format!("{SOCKET_ENV} must name the Playpen pass broker socket"),
            })?;
        let broker = Self {
            socket,
            pass: pass.to_owned(),
        };
        let hello: Hello = broker.read("hello")?;
        let required = [
            "hello",
            "pass",
            "watch",
            "block-spend",
            "referenced-spend",
            "spend-batch",
            "receipt",
            "verified-ledger",
        ];
        if hello.protocol != PROTOCOL
            || !hello.identity.revision_matches()
            || !required
                .iter()
                .all(|capability| hello.identity.has(capability))
            || hello.file != pass
        {
            return Err(broker.error("incompatible Playpen broker or unexpected pass path"));
        }
        Ok(broker)
    }

    pub fn load_bound(&self) -> Result<PassSnapshot, hallpass::Error> {
        self.load(&self.pass)
    }

    pub fn load(&self, path: &Path) -> Result<PassSnapshot, hallpass::Error> {
        self.check_pass(path)?;
        let reply: PassReply = self.read("pass")?;
        if reply.file != self.pass || reply.stopping || reply.withdrawn.is_some() {
            return Err(self.error("Playpen withdrew the pass or is stopping the run"));
        }
        let digest = Digest::of(reply.text.as_bytes());
        let pass = Pass::parse(&reply.text).map_err(|problems| hallpass::Error::Invalid {
            path: self.pass.clone(),
            problems,
        })?;
        if digest.to_string() != reply.digest || pass.id != reply.pass_id {
            return Err(self.error("Playpen broker returned inconsistent pass evidence"));
        }
        Ok(PassSnapshot {
            pass,
            digest,
            path: self.pass.clone(),
        })
    }

    pub fn check_pass(&self, path: &Path) -> Result<(), hallpass::Error> {
        if path != self.pass {
            return Err(self.error("Playpen broker cannot serve a different pass"));
        }
        Ok(())
    }

    fn read<T: serde::de::DeserializeOwned>(&self, op: &str) -> Result<T, hallpass::Error> {
        let reply = self
            .request(op, &json!({"op": op}))
            .map_err(|e| self.error(e))?;
        if reply["result"] != "ok" {
            return Err(self.error(format!("Playpen broker rejected {op}: {}", reply["error"])));
        }
        serde_json::from_value(reply).map_err(|e| self.error(e))
    }

    pub fn error(&self, message: impl std::fmt::Display) -> hallpass::Error {
        hallpass::Error::Io {
            path: self.pass.clone(),
            message: message.to_string(),
        }
    }

    pub fn request(&self, op: &str, request: &Value) -> io::Result<Value> {
        let mut request = serde_json::to_vec(request)?;
        request.push(b'\n');
        if request.len() > MAX_REQUEST {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Playpen broker request exceeds 1 MiB",
            ));
        }
        let mut stream = UnixStream::connect(&self.socket)?;
        stream.set_read_timeout(Some(IO_TIMEOUT))?;
        stream.set_write_timeout(Some(IO_TIMEOUT))?;
        stream.write_all(&request)?;
        let mut line = Vec::new();
        BufReader::new(stream)
            .take(MAX_REPLY)
            .read_until(b'\n', &mut line)?;
        if !line.ends_with(b"\n") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incomplete Playpen broker reply",
            ));
        }
        let reply: Value = serde_json::from_slice(&line)?;
        if reply["op"] != op {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Playpen broker replied to a different operation",
            ));
        }
        Ok(reply)
    }
}

#[derive(Deserialize)]
pub struct LedgerDebit {
    pub seq: u64,
    #[serde(with = "hallpass::time::serde::rfc3339")]
    pub time: hallpass::time::OffsetDateTime,
    pub charges: Vec<hallpass::DebitCharge>,
    pub digest: String,
    pub receipt: Option<hallpass::DebitReceipt>,
}

pub struct LedgerEvidence {
    pub debits: Vec<LedgerDebit>,
    pub reconciliations: Vec<Vec<String>>,
    pub unreconciled_adoption: Option<u64>,
}

#[derive(Deserialize)]
struct LedgerReply {
    entries: Vec<Value>,
    reference_reconciliations: Vec<LedgerReconciliation>,
    unreconciled_adoption: Option<u64>,
    totals: Vec<LedgerTotal>,
}

#[derive(Deserialize)]
struct LedgerReconciliation {
    references: Vec<String>,
}

#[derive(Deserialize)]
struct LedgerTotal {
    name: String,
    spent: u64,
}

#[derive(Deserialize)]
struct FoundReceipt {
    seq: u64,
    time: String,
    digest: String,
    charges: Vec<hallpass::DebitCharge>,
    /// hallpass 0.2.0's `ReceiptView`: the reference and every recorded
    /// target, every key present.
    receipt: FoundReceiptView,
    test_clock: bool,
}

#[derive(Deserialize)]
struct FoundReceiptView {
    caller_ref: Option<String>,
    targets: Vec<FoundTarget>,
}

#[derive(Deserialize)]
struct FoundTarget {
    target: String,
    name: Option<String>,
    label: String,
}

#[derive(Deserialize)]
struct ReceiptReply {
    pass_id: String,
    caller_ref: String,
    result: String,
    match_count: u64,
    matches: Vec<FoundReceipt>,
    truncated: bool,
    adoption_count: u64,
    reconciled_at: Vec<u64>,
    witness: String,
    warnings: Vec<String>,
}

impl ReceiptReply {
    /// The reply, and every match in it, is for `reference`.
    fn is_for(&self, reference: &str) -> bool {
        self.caller_ref == reference
            && self
                .matches
                .iter()
                .all(|found| found.receipt.caller_ref.as_deref() == Some(reference))
    }

    fn verified_result(&self) -> Result<&'static str, String> {
        // The receipt operation sees the available chain. After an adoption,
        // a visible match (or its absence) cannot by itself establish what
        // happened before that chain. Reconciliation rows can explicitly
        // identify the reference as one that could have been lost.
        if self.adoption_count != 0 || !self.reconciled_at.is_empty() {
            return Err(format!(
                "Playpen broker receipt history is inconclusive after {} ledger adoptions with {} reference reconciliations reported",
                self.adoption_count,
                self.reconciled_at.len(),
            ));
        }
        let visible = u64::try_from(self.matches.len()).unwrap_or(u64::MAX);
        if visible > self.match_count || self.truncated != (visible < self.match_count) {
            return Err("Playpen broker returned inconsistent receipt counts".to_owned());
        }
        match (self.result.as_str(), self.match_count, visible) {
            ("found", 1, 1) => Ok("found"),
            ("absent", 0, 0) => Ok("absent"),
            ("ambiguous", 2.., 2..) => Ok("ambiguous"),
            _ => Err(format!(
                "Playpen broker receipt evidence is inconclusive: {}",
                self.result
            )),
        }
    }
}

fn checked_witness(witness: &str) -> Option<&'static str> {
    match witness {
        "matches" => Some("matches"),
        "extended" => Some("extended"),
        "fresh" => Some("fresh"),
        _ => None,
    }
}

impl Broker {
    pub fn path(&self) -> &Path {
        &self.pass
    }

    fn read_evidence(
        &self,
        op: &str,
        input: &Value,
        pass: &PassSnapshot,
    ) -> Result<Value, hallpass::Error> {
        self.check_pass(&pass.path)?;
        let reply = self.request(op, input).map_err(|error| self.error(error))?;
        if reply["result"] == "error" {
            return Err(self.error(format!(
                "Playpen broker rejected {op}: {}",
                reply["error"]["message"]
            )));
        }
        if reply["file"].as_str().map(Path::new) != Some(self.path())
            || reply["pass_id"] != pass.pass.id
        {
            return Err(self.error("Playpen broker returned evidence for a different pass"));
        }
        Ok(reply)
    }

    pub fn receipt(
        &self,
        pass: &PassSnapshot,
        reference: &str,
    ) -> Result<hallpass::evidence::ReceiptLookup, hallpass::Error> {
        const OP: &str = "receipt";
        let reply = self.read_evidence(OP, &json!({"op": OP, "caller_ref": reference}), pass)?;
        let value: ReceiptReply =
            serde_json::from_value(reply).map_err(|error| self.error(error))?;
        if !value.is_for(reference) {
            return Err(self.error("Playpen broker returned evidence for a different reference"));
        }
        let witness = checked_witness(&value.witness)
            .ok_or_else(|| self.error("Playpen broker could not verify the receipt witness"))?;
        let result = value.verified_result().map_err(|error| self.error(error))?;
        let caller_ref = value.caller_ref.clone();
        Ok(hallpass::evidence::ReceiptLookup {
            pass_id: value.pass_id,
            caller_ref: value.caller_ref,
            result,
            match_count: value.match_count,
            matches: value
                .matches
                .into_iter()
                .map(|found| hallpass::evidence::FoundReceipt {
                    seq: found.seq,
                    time: found.time,
                    digest: found.digest,
                    charges: found.charges,
                    receipt: hallpass::evidence::ReceiptView {
                        caller_ref: Some(caller_ref.clone()),
                        targets: found
                            .receipt
                            .targets
                            .into_iter()
                            .map(|target| hallpass::evidence::TargetView {
                                target: target.target,
                                name: target.name,
                                label: target.label,
                            })
                            .collect(),
                    },
                    test_clock: found.test_clock,
                })
                .collect(),
            truncated: value.truncated,
            adoption_count: value.adoption_count,
            reconciled_at: value.reconciled_at,
            witness,
            warnings: value.warnings,
        })
    }

    fn ledger_reply(
        &self,
        pass: &PassSnapshot,
        counter: Option<&str>,
        totals_only: bool,
    ) -> Result<LedgerReply, hallpass::Error> {
        const OP: &str = "verified-ledger";
        let tail = totals_only.then_some(0);
        let reply = self.read_evidence(
            OP,
            &json!({"op": OP, "counter": counter, "tail": tail}),
            pass,
        )?;
        if reply["result"] != "ok"
            || reply["verified"] != true
            || reply["witness"]
                .as_str()
                .and_then(checked_witness)
                .is_none()
        {
            return Err(self.error("Playpen broker could not verify the ledger and its witness"));
        }
        serde_json::from_value(reply).map_err(|error| self.error(error))
    }

    pub fn counter_spent(
        &self,
        pass: &PassSnapshot,
        counter: &str,
    ) -> Result<Option<u64>, hallpass::Error> {
        Ok(self
            .ledger_reply(pass, Some(counter), true)?
            .totals
            .into_iter()
            .find(|total| total.name == counter)
            .map(|total| total.spent))
    }

    pub fn totals(&self, pass: &PassSnapshot) -> Result<BTreeMap<String, u64>, hallpass::Error> {
        Ok(self
            .ledger_reply(pass, None, true)?
            .totals
            .into_iter()
            .map(|total| (total.name, total.spent))
            .collect())
    }

    pub fn ledger(&self, pass: &PassSnapshot) -> Result<LedgerEvidence, hallpass::Error> {
        let reply = self.ledger_reply(pass, None, false)?;
        let mut debits = Vec::new();
        for entry in reply.entries {
            match entry["event"].as_str() {
                Some("debit") if entry["version"] == 1 => {
                    debits.push(serde_json::from_value(entry).map_err(|error| self.error(error))?);
                }
                None if entry["counter"].is_string() && entry["n"].is_u64() => {}
                _ => return Err(self.error("unrecognized verified ledger entry")),
            }
        }
        Ok(LedgerEvidence {
            debits,
            reconciliations: reply
                .reference_reconciliations
                .into_iter()
                .map(|row| row.references)
                .collect(),
            unreconciled_adoption: reply.unreconciled_adoption,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `HALLPASS_REVISION` is the commit in the `.cargo_vcs_info.json` of
    /// the hallpass crate this workspace resolves, so a hallpass upgrade
    /// cannot leave teapot refusing every playpen built from the same crate.
    #[test]
    fn hallpass_revision_is_the_built_crates_commit() {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let out = std::process::Command::new(cargo)
            .args(["metadata", "--format-version", "1", "--locked", "--offline"])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .expect("cargo metadata");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let meta: Value = serde_json::from_slice(&out.stdout).expect("metadata JSON");
        let manifest = meta["packages"]
            .as_array()
            .expect("packages")
            .iter()
            .find(|p| p["name"] == "hallpass")
            .and_then(|p| p["manifest_path"].as_str())
            .expect("hallpass in the resolved graph");
        let info = std::path::Path::new(manifest).with_file_name(".cargo_vcs_info.json");
        let info: Value = serde_json::from_str(&std::fs::read_to_string(&info).expect("vcs info"))
            .expect("vcs info JSON");
        assert_eq!(info["git"]["sha1"], HALLPASS_REVISION);
    }

    fn found() -> ReceiptReply {
        serde_json::from_value(json!({
            "pass_id": "test-pass",
            "caller_ref": "test-reference",
            "result": "found",
            "match_count": 1,
            "matches": [{
                "seq": 7, "time": "2026-11-27T00:00:00Z", "digest": Digest::of(b"pass").to_string(),
                "charges": [{"counter": "requests", "n": 1}],
                "receipt": {"caller_ref": "test-reference", "targets": [
                    {"target": "10.99.1.1:8080/tcp", "name": null, "label": "lab"},
                ]},
                "test_clock": false,
            }],
            "truncated": false,
            "adoption_count": 0,
            "reconciled_at": [],
            "witness": "matches",
            "warnings": [],
        }))
        .expect("receipt fixture")
    }

    #[test]
    fn a_match_recorded_under_another_reference_is_refused() {
        assert!(found().is_for("test-reference"));
        assert!(!found().is_for("other-reference"));
        let mut stray = found();
        stray.matches[0].receipt.caller_ref = Some("other-reference".to_owned());
        assert!(!stray.is_for("test-reference"));
        stray.matches[0].receipt.caller_ref = None;
        assert!(!stray.is_for("test-reference"));
    }

    #[test]
    fn receipt_requires_complete_history_even_with_a_matching_witness() {
        let mut present = found();
        assert_eq!(present.verified_result(), Ok("found"));
        let mut absent = found();
        "absent".clone_into(&mut absent.result);
        absent.match_count = 0;
        absent.matches.clear();
        assert_eq!(absent.verified_result(), Ok("absent"));

        for receipt in [&mut present, &mut absent] {
            receipt.adoption_count = 2;
            assert!(
                receipt
                    .verified_result()
                    .expect_err("adopted history")
                    .contains("2 ledger adoptions")
            );
            receipt.reconciled_at.extend(16..80);
            assert!(
                receipt
                    .verified_result()
                    .expect_err("reconciled history")
                    .contains("64 reference reconciliations")
            );
            receipt.adoption_count = 0;
            assert!(
                receipt.verified_result().is_err(),
                "reconciliation remains inconclusive"
            );
        }
    }

    #[test]
    fn a_truncated_receipt_cannot_establish_a_unique_match() {
        let mut receipt = found();
        receipt.truncated = true;
        assert!(receipt.verified_result().is_err());
        receipt.match_count = 2;
        assert!(receipt.verified_result().is_err());
        "ambiguous".clone_into(&mut receipt.result);
        let mut second = found().matches.pop().expect("second visible receipt");
        second.seq = 9;
        receipt.matches.push(second);
        receipt.match_count = 3;
        assert_eq!(receipt.verified_result(), Ok("ambiguous"));
    }
}
