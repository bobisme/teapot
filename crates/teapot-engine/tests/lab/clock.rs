//! Virtual jump past a leaf's `not_after` and past a pass's `valid_until`
//! (bn-2fs), and the rule that only `SystemClock` reads the wall clock.

use std::sync::Arc;
use std::time::{Duration, Instant};

use asupersync::time::sleep;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::time_provider::TimeProvider as _;
use rustls::{CertificateError, ClientConfig, ClientConnection, RootCertStore, ServerConfig};
use rustls::{ServerConnection, crypto::ring};
use teapot_engine::clock::{Clock, ClockTimeProvider, SharedClock};
use teapot_lab::clock::{DEFAULT_BASE, LabClock};
use teapot_lab::driver::Lab;
use teapot_lab::seed_loop::SeedLoop;
use time::{Duration as TimeDuration, OffsetDateTime};

const HOUR: Duration = Duration::from_secs(3600);

/// A pass-style window, compared as plain `OffsetDateTime`s (hallpass takes the
/// same `now` from its caller; bn-3e1 wires the real one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Window {
    NotYet,
    Open,
    Expired,
}

fn window(now: OffsetDateTime, from: OffsetDateTime, until: OffsetDateTime) -> Window {
    if now < from {
        Window::NotYet
    } else if now >= until {
        Window::Expired
    } else {
        Window::Open
    }
}

struct Pki {
    ca_der: CertificateDer<'static>,
    leaf_der: CertificateDer<'static>,
    leaf_key: Vec<u8>,
}

/// A CA valid for years and a leaf for `example.test` valid from `not_before` to
/// `not_after`.
fn pki(not_before: OffsetDateTime, not_after: OffsetDateTime) -> Pki {
    let ca_key = KeyPair::generate().expect("ca key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "lab test CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca_params.not_before = not_before - TimeDuration::days(365);
    ca_params.not_after = not_after + TimeDuration::days(3650);
    let ca = ca_params.self_signed(&ca_key).expect("ca cert");
    let issuer = Issuer::new(ca_params, ca_key);

    let leaf_key = KeyPair::generate().expect("leaf key");
    let mut leaf_params = CertificateParams::new(vec!["example.test".to_owned()]).expect("leaf");
    leaf_params.not_before = not_before;
    leaf_params.not_after = not_after;
    let leaf = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("leaf cert");
    Pki {
        ca_der: ca.der().clone(),
        leaf_der: leaf.der().clone(),
        leaf_key: leaf_key.serialize_der(),
    }
}

/// A full in-memory TLS handshake. Both configs take their time from `clock`.
fn handshake(clock: &SharedClock, pki: &Pki) -> Result<(), rustls::Error> {
    let provider = Arc::new(ring::default_provider());
    let time = ClockTimeProvider::new(clock.clone()).into_provider();
    let mut roots = RootCertStore::empty();
    roots.add(pki.ca_der.clone()).expect("root");
    let client = ClientConfig::builder_with_details(provider.clone(), time.clone())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let key = PrivateKeyDer::try_from(pki.leaf_key.clone()).expect("key der");
    let server = ServerConfig::builder_with_details(provider, time)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![pki.leaf_der.clone()], key)
        .expect("server config");
    let name = ServerName::try_from("example.test").expect("name");
    let mut c = ClientConnection::new(Arc::new(client), name).expect("client");
    let mut s = ServerConnection::new(Arc::new(server)).expect("server");
    for _ in 0..20 {
        let mut buf = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut buf).expect("write");
        }
        let mut rd = buf.as_slice();
        while !rd.is_empty() {
            s.read_tls(&mut rd).expect("read");
        }
        s.process_new_packets()?;
        let mut buf = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut buf).expect("write");
        }
        let mut rd = buf.as_slice();
        while !rd.is_empty() {
            c.read_tls(&mut rd).expect("read");
        }
        c.process_new_packets()?;
        if !c.is_handshaking() && !s.is_handshaking() {
            return Ok(());
        }
    }
    Err(rustls::Error::General(
        "handshake did not finish".to_owned(),
    ))
}

#[test]
fn a_virtual_hour_moves_now_by_an_hour_in_no_wall_time() {
    let started = Instant::now();
    let run = Lab::new("one virtual hour").run(1, |cx| async move {
        let clock = LabClock::default();
        let before = clock.now_utc();
        let mono_before = clock.monotonic();
        sleep(cx.now(), HOUR).await;
        (
            clock.now_utc() - before,
            clock.monotonic().saturating_sub(mono_before),
            clock.now_utc(),
        )
    });
    let (moved, mono, now) = run.output;
    assert_eq!(moved, TimeDuration::HOUR);
    assert_eq!(mono, HOUR);
    assert_eq!(now, DEFAULT_BASE + TimeDuration::HOUR);
    assert!(started.elapsed() < Duration::from_secs(5), "took wall time");
}

#[test]
fn the_rustls_adapter_reports_the_same_instant() {
    let run = Lab::new("adapter instant").run(2, |cx| async move {
        let clock = LabClock::default();
        let shared = clock.shared();
        let provider = ClockTimeProvider::new(shared.clone());
        sleep(cx.now(), HOUR + Duration::from_millis(250)).await;
        let unix = provider.current_time().map(|t| t.as_secs());
        (unix, shared.now_utc().unix_timestamp())
    });
    let (unix_secs, clock_secs) = run.output;
    // rustls reports whole seconds; the adapter rounds down.
    assert_eq!(
        unix_secs.and_then(|s| i64::try_from(s).ok()),
        Some(clock_secs)
    );
    assert_eq!(
        clock_secs,
        (DEFAULT_BASE + TimeDuration::HOUR).unix_timestamp()
    );
}

#[test]
fn a_pass_window_flips_to_expired_when_virtual_time_passes_its_end() {
    let run = Lab::new("pass window").run(3, |cx| async move {
        let clock = LabClock::default();
        let from = DEFAULT_BASE;
        let until = DEFAULT_BASE + TimeDuration::HOUR * 2;
        let mut seen = vec![window(clock.now_utc(), from, until)];
        sleep(cx.now(), HOUR).await;
        seen.push(window(clock.now_utc(), from, until));
        sleep(cx.now(), HOUR).await; // exactly `until`
        seen.push(window(clock.now_utc(), from, until));
        seen
    });
    assert_eq!(
        run.output,
        vec![Window::Open, Window::Open, Window::Expired]
    );

    let before = Lab::new("pass window not yet").run(3, |_cx| async move {
        let clock = LabClock::default();
        window(
            clock.now_utc(),
            DEFAULT_BASE + TimeDuration::HOUR,
            DEFAULT_BASE + TimeDuration::HOUR * 2,
        )
    });
    assert_eq!(before.output, Window::NotYet);
}

#[test]
fn a_virtual_jump_past_not_after_makes_rustls_reject_the_leaf() {
    let pki = pki(
        DEFAULT_BASE - TimeDuration::HOUR,
        DEFAULT_BASE + TimeDuration::minutes(90),
    );
    let pki = Arc::new(pki);
    let run = Lab::new("leaf expiry").run(4, move |cx| async move {
        let clock = LabClock::default().shared();
        let first = handshake(&clock, &pki);
        sleep(cx.now(), HOUR).await; // 60 of 90 minutes: still valid
        let second = handshake(&clock, &pki);
        sleep(cx.now(), HOUR).await; // 120 of 90 minutes: expired
        let third = handshake(&clock, &pki);
        (first, second, third)
    });
    let (first, second, third) = run.output;
    assert_eq!(first, Ok(()));
    assert_eq!(second, Ok(()));
    assert!(
        matches!(
            third,
            Err(rustls::Error::InvalidCertificate(
                CertificateError::Expired | CertificateError::ExpiredContext { .. }
            ))
        ),
        "{third:?}"
    );
}

#[test]
fn a_leaf_is_rejected_before_not_before_and_accepted_after_a_virtual_jump() {
    // A leaf valid only in the future of the lab's base date.
    let pki = Arc::new(pki(
        DEFAULT_BASE + TimeDuration::HOUR,
        DEFAULT_BASE + TimeDuration::HOUR * 3,
    ));
    let run = Lab::new("leaf not yet valid").run(5, move |cx| async move {
        let clock = LabClock::default().shared();
        let early = handshake(&clock, &pki);
        sleep(cx.now(), HOUR + Duration::from_secs(1)).await;
        let valid = handshake(&clock, &pki);
        (early, valid)
    });
    let (early, valid) = run.output;
    assert!(
        matches!(
            early,
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. }
            ))
        ),
        "{early:?}"
    );
    assert_eq!(valid, Ok(()));
}

#[test]
fn the_same_seed_gives_the_same_readings_and_all_seeds_agree_on_time() {
    let lab = Lab::new("clock determinism");
    let summary = SeedLoop::new(0..16)
        .min_distinct_schedules(1)
        .check(|seed| {
            lab.run(seed, |cx| async move {
                let clock = LabClock::default();
                let mut readings = Vec::new();
                for step in 1..=4_u64 {
                    sleep(cx.now(), Duration::from_secs(step * 1800)).await;
                    readings.push(clock.now_utc());
                }
                readings
            })
        });
    assert_eq!(summary.seeds, 16);
}

/// No decision path reads the wall clock except `SystemClock`: scan the engine's
/// sources for the calls that do.
#[test]
fn no_engine_source_reads_the_wall_clock_except_the_system_clock() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let needles = [
        "OffsetDateTime::now_utc",
        "SystemTime::now",
        "Instant::now",
        "UNIX_EPOCH",
        "wall_now",
        "wall_clock_now",
    ];
    let mut stack = vec![root.clone()];
    let mut offenders = Vec::new();
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read_dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|ext| ext != "rs") || path == root.join("clock.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("read");
            for (number, line) in text.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                if needles.iter().any(|needle| code.contains(needle)) {
                    offenders.push(format!(
                        "{}:{}: {}",
                        path.display(),
                        number + 1,
                        line.trim()
                    ));
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "wall clock reads:\n{}",
        offenders.join("\n")
    );
}
