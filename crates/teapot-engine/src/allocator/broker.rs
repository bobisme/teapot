//! Translate Playpen's accounting replies into the facts the allocator uses.

use hallpass::{
    DebitReceipt, Refusal, RefusalCode, SpendChargesBatchRequest, SpendChargesRequest, SpendRequest,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::enforce::broker::Broker;

#[derive(Deserialize)]
pub(super) struct Balance {
    pub(super) spent: u64,
    pub(super) total: Option<u64>,
}

#[derive(Deserialize)]
pub(super) struct ChargedUnit {
    pub(super) caller_ref: String,
    pub(super) seq: u64,
    pub(super) receipt: DebitReceipt,
}

pub(super) struct Spend {
    pub(super) refusal: Option<Refusal>,
    pub(super) balance: Option<Balance>,
    pub(super) seq: Option<u64>,
    pub(super) digest: String,
    pub(super) pass_id: String,
    pub(super) warnings: Vec<String>,
    pub(super) units: Vec<ChargedUnit>,
}

fn refusal_code(code: &str) -> Option<RefusalCode> {
    [
        RefusalCode::NotYetValid,
        RefusalCode::Expired,
        RefusalCode::Revoked,
        RefusalCode::WindowTooShort,
        RefusalCode::EmbeddedIpv4,
        RefusalCode::NetworkOrBroadcast,
        RefusalCode::AddressNotListed,
        RefusalCode::PortNotListed,
        RefusalCode::NameRequired,
        RefusalCode::NameNotListed,
        RefusalCode::UnknownCounter,
        RefusalCode::RequiredCounterMissing,
        RefusalCode::TargetRequired,
        RefusalCode::DuplicateReference,
        RefusalCode::ReferenceInconclusive,
        RefusalCode::CeilingReached,
        RefusalCode::PassChanged,
    ]
    .into_iter()
    .find(|candidate| candidate.as_str() == code)
}

#[derive(Deserialize)]
struct WireRefusal {
    code: String,
    message: String,
}

#[derive(Deserialize)]
struct WireSpend {
    result: String,
    refusal: Option<WireRefusal>,
    seq: Option<u64>,
    digest: Option<String>,
    pass_id: Option<String>,
    warnings: Vec<String>,
    charges: Option<Vec<Balance>>,
    spent: Option<u64>,
    total: Option<u64>,
    units: Option<Vec<ChargedUnit>>,
    requested: Option<usize>,
    committed: Option<usize>,
    spent_before: Option<u64>,
    projected_spent: Option<u64>,
    refused_unit: Option<usize>,
    receipt: Option<DebitReceipt>,
}

fn decode_spend(broker: &Broker, op: &str, input: &Value) -> Result<WireSpend, hallpass::Error> {
    let reply = broker
        .request(op, input)
        .map_err(|error| broker.error(format!("{op} recording uncertain: {error}")))?;
    if reply["result"] == "error" {
        let error = &reply["error"];
        let recording = error["recording"].as_str().unwrap_or("uncertain");
        return Err(broker.error(format!("{op} {recording}: {}", error["message"])));
    }
    if reply["file"].as_str().map(std::path::Path::new) != Some(broker.path()) {
        return Err(broker.error(format!("{op} recording uncertain: unexpected pass path")));
    }
    serde_json::from_value(reply)
        .map_err(|error| broker.error(format!("{op} recording uncertain: {error}")))
}

fn normalize(
    broker: &Broker,
    reply: WireSpend,
    batch_size: Option<usize>,
    expected_digest: Option<hallpass::Digest>,
) -> Result<Spend, hallpass::Error> {
    let bad =
        || broker.error("Playpen broker returned inconsistent spend evidence; recording uncertain");
    let units = reply.units.unwrap_or_default();
    let balance = reply
        .spent
        .map(|spent| Balance {
            spent,
            total: reply.total,
        })
        .or_else(|| reply.charges.and_then(|charges| charges.into_iter().next()));
    let refusal = match (reply.result.as_str(), reply.refusal) {
        ("allowed", None) => {
            if let Some(requested) = batch_size {
                if reply.requested != Some(requested)
                    || reply.committed != Some(requested)
                    || units.len() != requested
                    || units.iter().any(|unit| unit.seq == 0)
                    || balance.as_ref().map(|balance| balance.spent) != reply.projected_spent
                    || reply
                        .spent_before
                        .and_then(|spent| spent.checked_add(requested as u64))
                        != reply.projected_spent
                {
                    return Err(bad());
                }
            } else if reply.seq.is_none_or(|seq| seq == 0) {
                return Err(bad());
            }
            let digest = reply
                .digest
                .as_deref()
                .and_then(|value| value.parse::<hallpass::Digest>().ok());
            if balance.is_none()
                || reply.pass_id.is_none()
                || digest.is_none()
                || expected_digest.is_some_and(|expected| Some(expected) != digest)
            {
                return Err(bad());
            }
            None
        }
        ("refused", Some(refusal)) if reply.seq.is_none() && units.is_empty() => {
            if let Some(requested) = batch_size
                && (reply.committed != Some(0)
                    || (reply.requested.is_some()
                        && (reply.requested != Some(requested)
                            || reply.spent_before != reply.spent
                            || reply
                                .spent_before
                                .and_then(|spent| spent.checked_add(requested as u64))
                                != reply.projected_spent
                            || reply
                                .refused_unit
                                .is_none_or(|unit| unit == 0 || unit > requested))))
            {
                return Err(bad());
            }
            let code =
                refusal_code(&refusal.code).ok_or_else(|| broker.error(refusal.message.clone()))?;
            Some(Refusal {
                code,
                message: refusal.message,
            })
        }
        _ => return Err(bad()),
    };
    Ok(Spend {
        refusal,
        balance,
        seq: reply.seq,
        digest: reply.digest.unwrap_or_default(),
        pass_id: reply.pass_id.unwrap_or_default(),
        warnings: reply.warnings,
        units,
    })
}

pub(super) fn block(broker: &Broker, request: &SpendRequest<'_>) -> Result<Spend, hallpass::Error> {
    const OP: &str = "block-spend";
    let reply = decode_spend(
        broker,
        OP,
        &json!({
            "op": OP, "counter": request.counter, "n": request.amount,
            "digest": request.expect_digest.map(|digest| digest.to_string()), "note": request.note,
        }),
    )?;
    normalize(broker, reply, None, request.expect_digest)
}

pub(super) fn referenced(
    broker: &Broker,
    request: &SpendChargesRequest<'_>,
) -> Result<Spend, hallpass::Error> {
    const OP: &str = "referenced-spend";
    let reply = decode_spend(
        broker,
        OP,
        &json!({
            "op": OP, "charges": request.charges.iter().map(|charge| json!({
                "counter": charge.counter, "n": charge.amount,
            })).collect::<Vec<_>>(),
            "digest": request.policy.expect_digest.map(|digest| digest.to_string()),
            "note": request.policy.note, "caller_ref": request.caller_ref,
            "to": request.policy.target.into_iter().map(|target| target.to_string()).collect::<Vec<_>>(),
            "require_new_ref": request.require_new_ref, "record_target": request.record_targets,
        }),
    )?;
    if reply.result == "allowed"
        && reply
            .receipt
            .as_ref()
            .and_then(|receipt| receipt.caller_ref.as_deref())
            != request.caller_ref
    {
        return Err(broker
            .error("Playpen broker returned an unexpected caller reference; recording uncertain"));
    }
    normalize(broker, reply, None, request.policy.expect_digest)
}

pub(super) fn batch(
    broker: &Broker,
    request: &SpendChargesBatchRequest<'_>,
) -> Result<Spend, hallpass::Error> {
    const OP: &str = "spend-batch";
    let first = request
        .units
        .first()
        .ok_or_else(|| broker.error("no units in the spend batch"))?;
    let reply = decode_spend(
        broker,
        OP,
        &json!({
            "op": OP, "counter": first.policy.counter,
            "digest": first.policy.expect_digest.map(|digest| digest.to_string()),
            "units": request.units.iter().map(|unit| json!({
                "caller_ref": unit.caller_ref, "to": unit.policy.target.map(|target| target.to_string()),
            })).collect::<Vec<_>>(),
        }),
    )?;
    normalize(
        broker,
        reply,
        Some(request.units.len()),
        first.policy.expect_digest,
    )
}

impl From<hallpass::SpendOutcome> for Spend {
    fn from(value: hallpass::SpendOutcome) -> Self {
        Self {
            refusal: value.refusal,
            balance: Some(Balance {
                spent: value.spent,
                total: value.total,
            }),
            seq: value.seq,
            digest: value.digest.to_string(),
            pass_id: value.pass_id,
            warnings: value.warnings,
            units: Vec::new(),
        }
    }
}

impl From<hallpass::SpendChargesOutcome> for Spend {
    fn from(value: hallpass::SpendChargesOutcome) -> Self {
        Self {
            refusal: value.refusal,
            balance: value.charges.into_iter().next().map(|charge| Balance {
                spent: charge.spent,
                total: charge.total,
            }),
            seq: value.seq,
            digest: value.digest.to_string(),
            pass_id: value.pass_id,
            warnings: value.warnings,
            units: Vec::new(),
        }
    }
}

impl From<hallpass::SpendChargesBatchOutcome> for Spend {
    fn from(value: hallpass::SpendChargesBatchOutcome) -> Self {
        Self {
            refusal: value.refusal,
            balance: Some(Balance {
                spent: value.spent,
                total: value.total,
            }),
            seq: None,
            digest: value.digest.to_string(),
            pass_id: value.pass_id,
            warnings: value.warnings,
            units: value
                .units
                .into_iter()
                .map(|unit| ChargedUnit {
                    caller_ref: unit.caller_ref,
                    seq: unit.seq,
                    receipt: unit.receipt,
                })
                .collect(),
        }
    }
}
