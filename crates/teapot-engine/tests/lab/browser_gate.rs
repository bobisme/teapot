//! bn-3a3c: the sandbox gate with a real Chromium (ignored; `just
//! browser-tests`).
//!
//! A `teapot browser` session (`browser::launch::Session`, the product's
//! launch path) runs Playwright's Chromium against a stand-in proxy that
//! records, for each request it reads, the session's [`SandboxGate`] epoch
//! at that moment. The normal path must still work: the gate opens on the
//! blank page's renderer, the page loads, and not one request for the target
//! reached the proxy before the gate opened. Headed runs only with a display.
//!
//! The gate closes with the browser, and this proxy is not gated, so it can
//! still read a request (the page's favicon) after that (bn-1d9kw). Such a
//! request is not one from before the gate opened: the epoch tells the two
//! apart, `is_open` does not.
//!
//! The deterministic tests of the gate (no renderer yet, an unsandboxed
//! renderer, the order of `DevTools` commands) are in
//! `commands::browser::tests`; the listener's refusal at the wire is in
//! `crate::job_listener`.

use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use teapot_core::dirs::Env;
use teapot_engine::browser::discover::{self, FoundBy};
use teapot_engine::browser::launch::{
    LaunchSpec, Purpose, SandboxWatch, Session, SessionEvent, SessionSpec,
};
use teapot_engine::browser::profile::Profile;
use teapot_engine::browser::sandbox::SandboxGate;
use teapot_engine::clock::SystemClock;
use teapot_test_support::facility::{Facility, has};
use teapot_test_support::sock::bounded;

use crate::crawl_driver::real::disk_tempdir;

const TARGET: &str = "http://gate.test/";
const PAGE: &str = "<!doctype html><title>gated</title><p>ok</p>";

/// Each request line the stand-in proxy read, and the gate's epoch then
/// ([`SandboxGate::epoch`]): 0 until the gate first opens, never 0 again.
type Seen = Arc<Mutex<Vec<(String, u64)>>>;

/// A stand-in proxy on loopback: answers a GET for [`TARGET`] with
/// [`PAGE`], anything else with `403`.
fn proxy(gate: &SandboxGate) -> (SocketAddr, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen: Seen = Arc::default();
    let record = Arc::clone(&seen);
    let gate = gate.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let record = Arc::clone(&record);
            let gate = gate.clone();
            std::thread::spawn(move || {
                let stream = bounded(stream);
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                loop {
                    // One deadline for each request, not for the connection.
                    stream.restart();
                    let mut first = String::new();
                    if reader.read_line(&mut first).unwrap_or(0) == 0 {
                        return;
                    }
                    let epoch = gate.epoch();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                            break;
                        }
                    }
                    let first = first.trim_end().to_owned();
                    record
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push((first.clone(), epoch));
                    let mut out = &stream;
                    let reply = if first.starts_with(&format!("GET {TARGET} ")) {
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\n\r\n{PAGE}",
                            PAGE.len()
                        )
                    } else {
                        "HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            .to_owned()
                    };
                    if out.write_all(reply.as_bytes()).is_err() || reply.contains("403") {
                        return;
                    }
                }
            });
        }
    });
    (addr, seen)
}

fn chromium() -> PathBuf {
    let mut env = Env::new();
    for name in ["HOME", discover::PLAYWRIGHT_ENV] {
        if let Some(v) = std::env::var_os(name) {
            env = env.with(name, v);
        }
    }
    discover::playwright(&env).expect("Playwright's Chromium (~/.cache/ms-playwright)")
}

fn spec(
    cache: &std::path::Path,
    proxy: SocketAddr,
    headless: bool,
    gate: &SandboxGate,
) -> SessionSpec {
    let mut extra_env = Vec::new();
    if !headless
        && std::env::var_os("XAUTHORITY").is_none()
        && let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
        && home.join(".Xauthority").is_file()
    {
        // The profile's HOME would hide the X cookie (as `teapot browser`).
        extra_env.push(("XAUTHORITY".to_owned(), home.join(".Xauthority")));
    }
    SessionSpec {
        launch: LaunchSpec {
            executable: chromium(),
            found_by: FoundBy::Playwright,
            profile: Profile::create(cache).expect("profile"),
            proxy,
            spki_pin: "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=".to_owned(),
            headless,
            config_args: Vec::new(),
            start_url: None,
            purpose: Purpose::Browse,
            extra_env,
            clock: SystemClock::shared(),
        },
        url: Some(TARGET.to_owned()),
        timeout: Duration::from_secs(30),
        capture_capability: None,
        keep_open: false,
        gate: gate.clone(),
        watch: SandboxWatch::default(),
    }
}

/// Every request for the target came after the gate opened, and the page's
/// own while it was open; returns how many there were.
fn target_requests_after_the_gate(seen: &Seen) -> usize {
    let seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let target: Vec<&(String, u64)> = seen
        .iter()
        .filter(|(l, _)| l.contains("gate.test"))
        .collect();
    for (line, epoch) in &target {
        assert_ne!(
            *epoch, 0,
            "{line} reached the proxy before the gate opened: {seen:?}"
        );
        assert!(
            SandboxGate::epoch_open(*epoch) || !line.starts_with(&format!("GET {TARGET} ")),
            "{line} reached the proxy after the gate closed: {seen:?}"
        );
    }
    target.len()
}

#[test]
#[ignore = "needs Playwright's Chromium; run with --ignored"]
fn real_chromium_headless_session_passes_the_sandbox_gate_before_its_first_request() {
    let cache = disk_tempdir();
    let gate = SandboxGate::new();
    let (addr, seen) = proxy(&gate);
    let spec = spec(cache.path(), addr, true, &gate);
    // bn-gncm4: the browser's TMPDIR (where Chromium puts its singleton
    // socket directory) is the profile's, so it goes with the profile.
    let browser_tmp = spec
        .launch
        .profile
        .env()
        .into_iter()
        .find_map(|(k, v)| (k == "TMPDIR").then_some(v))
        .expect("TMPDIR");
    let events = Session::start(spec).wait();
    let Some(SessionEvent::Done(done)) = events.into_iter().last() else {
        panic!("no result");
    };
    let closed = done.map_err(|(e, _)| e).expect("the session");
    assert!(
        std::fs::symlink_metadata(&browser_tmp).is_err(),
        "the browser's temp directory is left: {}",
        browser_tmp.display()
    );
    assert!(closed.sandbox.verified, "{:?}", closed.sandbox);
    assert!(
        closed.sandbox.renderers.iter().all(|r| r.seccomp == 2),
        "{:?}",
        closed.sandbox
    );
    let page = closed.page.expect("a page");
    assert_eq!(page.error, None, "{page:?}");
    assert_eq!(page.title.as_deref(), Some("gated"), "{page:?}");
    assert!(target_requests_after_the_gate(&seen) >= 1);
    assert!(!gate.is_open(), "closed with the browser");
    assert!(closed.profile_removed);
}

#[test]
#[ignore = "needs Playwright's Chromium and a display; run with --ignored"]
fn real_chromium_headed_session_passes_the_sandbox_gate_before_its_first_request() {
    if !has(Facility::Display) {
        return;
    }
    let cache = disk_tempdir();
    let gate = SandboxGate::new();
    let (addr, seen) = proxy(&gate);
    let mut session = Session::start(spec(cache.path(), addr, false, &gate));
    let mut loaded = false;
    for _ in 0..600 {
        if let Some(SessionEvent::Done(done)) = session.try_next() {
            panic!("the headed browser ended early: {done:?}");
        }
        if target_requests_after_the_gate(&seen) >= 1 {
            loaded = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(loaded, "the headed browser never asked for the page");
    assert!(gate.is_open());
    session.terminate_and_wait();
    assert!(!gate.is_open(), "closed with the browser");
    target_requests_after_the_gate(&seen);
}
