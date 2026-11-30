//! Proves the hallpass crate (crates.io, `=0.2.0`) links into the engine and
//! answers as teapot's gate will ask it (bn-32n, bn-2pp). The gate itself is
//! bn-3e1.

use hallpass::time::{Duration, OffsetDateTime};
use hallpass::{Decision, HostName, Pass, RefusalCode, Target};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use teapot_engine::allocator::spender::{Charge, SpendRequest, Spender, StateDir, StateDirSpender};

/// 2026-11-20T09:00:00Z, inside the pass window (08:00 to 18:00).
const NOW_UNIX: i64 = 1_795_165_200;

const PASS: &str = r#"format = 1
id = "crate-1"
name = "hallpass crate check"

[approval]
owner = "Example Corp"
reference = "email of 2026-11-18"
operator = "Bob"
valid_from = "2026-11-20T08:00:00Z"
valid_until = "2026-11-20T18:00:00Z"
revoked = false

[[destination]]
label = "shared"
address = "198.51.100.7"
protocol = "tcp"
ports = [443]
names = ["app.example.com"]
"#;

const BATCH_PASS: &str = r#"format = 1
id = "crate-batch-1"
name = "hallpass crate atomic batch check"

[approval]
owner = "Example Corp"
reference = "local focused test"
operator = "Teapot"
valid_from = "2026-11-20T08:00:00Z"
valid_until = "2026-11-20T18:00:00Z"
revoked = false

[[destination]]
label = "loopback"
address = "127.0.0.1"
protocol = "tcp"
ports = [8443]

[ceilings]
requests = 2
"#;

fn ask(target: &str, name: &str) -> Result<Decision, String> {
    let pass = Pass::parse(PASS).map_err(|problems| format!("{problems:?}"))?;
    let now = OffsetDateTime::from_unix_timestamp(NOW_UNIX).map_err(|e| e.to_string())?;
    let target = target.parse::<Target>()?;
    let name = name.parse::<HostName>()?;
    Ok(pass.permits_named(&target, Some(&name), now, Duration::ZERO))
}

const fn code(decision: &Decision) -> Option<RefusalCode> {
    match decision {
        Decision::Refused(refusal) => Some(refusal.code),
        Decision::Allowed { .. } => None,
    }
}

#[test]
fn listed_name_at_allowed_address_is_allowed() -> Result<(), String> {
    let decision = ask("198.51.100.7:443/tcp", "app.example.com")?;
    assert_eq!(
        decision,
        Decision::Allowed {
            label: "shared".into()
        }
    );
    Ok(())
}

#[test]
fn unlisted_name_is_refused() -> Result<(), String> {
    let decision = ask("198.51.100.7:443/tcp", "other.example.com")?;
    assert_eq!(code(&decision), Some(RefusalCode::NameNotListed));
    if let Decision::Refused(r) = &decision {
        assert_eq!(r.code.as_str(), "name-not-listed");
    }
    Ok(())
}

#[test]
fn unlisted_address_is_refused() -> Result<(), String> {
    let decision = ask("198.51.100.8:443/tcp", "app.example.com")?;
    assert_eq!(code(&decision), Some(RefusalCode::AddressNotListed));
    if let Decision::Refused(r) = &decision {
        assert_eq!(r.code.as_str(), "address-not-listed");
    }
    Ok(())
}

#[test]
fn compound_references_are_all_refused_or_all_committed() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = tempfile::tempdir()?;
    let pass = fixture.path().join("batch.pass.toml");
    fs::write(&pass, BATCH_PASS)?;
    fs::set_permissions(&pass, fs::Permissions::from_mode(0o600))?;
    let spender = StateDirSpender(StateDir::new(fixture.path().join("hallpass-state")));
    let now = OffsetDateTime::from_unix_timestamp(NOW_UNIX)?;
    let references = [
        "teapot/compound/1",
        "teapot/compound/2",
        "teapot/compound/3",
    ];
    let mut units: Vec<_> = references
        .iter()
        .map(|reference| {
            SpendRequest::new(Charge::new("requests", 1))
                .caller_ref(*reference)
                .require_new_ref()
        })
        .collect();
    let target: hallpass::Target = "127.0.0.1:8443/tcp".parse()?;
    units[1] = units[1].clone().to(target);

    let refused = spender.spend_charges_batch(&pass, &units, now)?;
    // hallpass 0.2.0 counts units from 0: the third unit is index 2.
    assert_eq!(refused.refused_unit, Some(2));
    let refusal = refused.refusal.as_ref().expect("ceiling refusal");
    assert_eq!(refusal.code, RefusalCode::CeilingReached);
    assert_eq!(
        refusal.message,
        "unit 3 of the atomic batch charges 1 from `requests`, which would exceed the ceiling 2: 0 actually spent before the batch, 2 charged by the units before it, 0 left; this batch is all-or-none, so this refusal commits 0 of 3 units; stop, submit a smaller atomic batch, or ask the owner to raise the ceiling in writing"
    );
    assert_eq!(refused.units, Vec::new());
    assert_eq!(refused.charges[0].spent, 0);
    // A refusal before any debit leaves no ledger behind (hallpass 0.2.0).
    let ledger = hallpass::ledger_path(&pass);
    assert!(!ledger.exists());

    fs::write(&pass, BATCH_PASS.replace("requests = 2", "requests = 3"))?;
    let committed = spender.spend_charges_batch(&pass, &units, now)?;
    assert!(committed.refusal.is_none());
    assert_eq!(committed.charges[0].spent, 3);
    assert_eq!(
        committed
            .units
            .iter()
            .map(|unit| unit.seq)
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );
    assert_eq!(committed.units[1].receipt.targets.len(), 1);
    assert_eq!(fs::read_to_string(&ledger)?.lines().count(), 2);

    let loaded = hallpass::load(&pass)?;
    for (index, reference) in references.into_iter().enumerate() {
        let evidence = spender.receipt(&loaded, reference)?;
        assert_eq!(evidence.result, "found");
        assert_eq!(evidence.matches[0].seq, index as u64 + 1);
    }
    Ok(())
}
