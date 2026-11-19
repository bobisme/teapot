//! Proves the vendored hallpass snapshot links into the engine and answers as
//! teapot's gate will ask it (bn-32n). The gate itself is bn-3e1.

use hallpass::time::{Duration, OffsetDateTime};
use hallpass::{Decision, HostName, Pass, RefusalCode, Target};

/// 2026-11-20T09:00:00Z, inside the pass window (08:00 to 18:00).
const NOW_UNIX: i64 = 1_795_165_200;

const PASS: &str = r#"
format = 1
id = "vendored-1"
name = "vendored hallpass check"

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
ports = "443"
names = ["app.example.com"]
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
