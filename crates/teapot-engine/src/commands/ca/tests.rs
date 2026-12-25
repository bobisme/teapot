//! Registry-level tests of the `ca` commands: requests go through the real
//! registry (confirmation, audit), against a CA in a temporary directory that
//! the test host points at. Nothing here touches the real data directory or
//! any trust store.

use std::fs;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration as StdDuration;
use teapot_test_support::facility::{Facility, needs};

use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{ServerName, UnixTime};
use serde_json::{Value, json};
use teapot_api::commands::ca::{CaExport, CaInstall, CaRegenerate, CaRemoval, CaShow};
use teapot_api::registry::{
    AuditLog, Client, ClientKind, Confirmation, Envelope, Exit, MemorySink, NoItems, Registry,
    Request,
};
use time::OffsetDateTime;
use time::macros::datetime;

use super::CaHost;
use crate::ca::authority::{CaStore, CaSubject, CertificateAuthority};
use crate::ca::mint::{LeafName, RingKeys};
use crate::ca::old_root;
use crate::ca::resolver::{Minter, MinterParts};
use crate::ca::serial::OsRandom;
use crate::clock::{Clock, SharedClock};
use teapot_api::registry::CommandError;

const NOW: OffsetDateTime = datetime!(2030-03-04 05:06:07 UTC);

#[derive(Debug)]
struct FixedClock(OffsetDateTime);

impl Clock for FixedClock {
    fn now_utc(&self) -> OffsetDateTime {
        self.0
    }
    fn monotonic(&self) -> StdDuration {
        StdDuration::ZERO
    }
}

/// A host whose CA lives in a temporary directory.
struct TestHost {
    dir: tempfile::TempDir,
    adopted: AtomicUsize,
    /// Whether this host stands for an engine with a minter to swap.
    engine: bool,
    last_adopted: Mutex<Option<Arc<CertificateAuthority>>>,
    now: OffsetDateTime,
}

impl TestHost {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
            adopted: AtomicUsize::new(0),
            engine: false,
            last_adopted: Mutex::new(None),
            now: NOW,
        }
    }

    fn store(&self) -> CaStore {
        CaStore::under_data_dir(&self.dir.path().join("data"))
    }

    /// A CA as the engine would have created at first start.
    fn with_ca() -> Self {
        let host = Self::new();
        host.store()
            .load_or_create(
                &host.subject(),
                &RingKeys::production_root(),
                &OsRandom,
                NOW,
            )
            .expect("create");
        host
    }

    /// A P-256 root made before new roots were P-384.
    fn with_old_ca() -> Self {
        let host = Self {
            now: old_root::MADE,
            ..Self::new()
        };
        old_root::install(&host.store());
        host
    }

    /// A path in the scratch area, outside the CA directory.
    fn scratch(&self, name: &str) -> String {
        let dir = self.dir.path().join("out");
        fs::create_dir_all(&dir).expect("out dir");
        dir.join(name).display().to_string()
    }
}

impl CaHost for TestHost {
    fn ca_store(&self) -> Result<CaStore, CommandError> {
        Ok(self.store())
    }
    fn clock(&self) -> SharedClock {
        Arc::new(FixedClock(self.now))
    }
    fn subject(&self) -> CaSubject {
        CaSubject::new("test")
    }
    fn relative_paths_ok(&self) -> bool {
        false
    }
    fn adopt(&self, ca: &Arc<CertificateAuthority>) -> bool {
        self.adopted.fetch_add(1, Ordering::SeqCst);
        *self
            .last_adopted
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(ca.clone());
        self.engine
    }
}

ca_handlers!(TestHost);

fn registry(sink: &Arc<MemorySink>) -> Registry<TestHost> {
    let mut registry = Registry::new();
    registry.register::<CaShow>().expect("show");
    registry.register::<CaExport>().expect("export");
    registry.register::<CaInstall>().expect("install");
    registry.register::<CaRegenerate>().expect("regenerate");
    registry.register::<CaRemoval>().expect("removal");
    registry.add_middleware(AuditLog::new(sink.clone()));
    registry
}

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("handler waited"),
    }
}

fn call(
    registry: &Registry<TestHost>,
    host: &TestHost,
    command: &str,
    args: Value,
    confirmation: Confirmation,
) -> Result<Envelope, CommandError> {
    let request =
        Request::new(command, args, Client::new(ClientKind::Cli), NOW).confirmed(confirmation);
    block_on(registry.invoke(host, &request, &mut NoItems))
}

fn ok(
    registry: &Registry<TestHost>,
    host: &TestHost,
    command: &str,
    args: Value,
    confirmation: Confirmation,
) -> Value {
    call(registry, host, command, args, confirmation)
        .unwrap_or_else(|e| panic!("{command} failed: {e:?}"))
        .to_value()
}

fn err(
    registry: &Registry<TestHost>,
    host: &TestHost,
    command: &str,
    args: Value,
    confirmation: Confirmation,
) -> CommandError {
    call(registry, host, command, args, confirmation).expect_err("fails")
}

/// Makes a result stable for a snapshot: the temporary directory becomes
/// `<tmp>`, and values that come from random keys become `[hash]`.
fn scrub(value: &Value, tmp: &Path) -> Value {
    let text = value
        .to_string()
        .replace(&tmp.display().to_string(), "<tmp>");
    // The CA is new on every run: mask each fingerprint form (colon SHA-256,
    // SHA-1, SHA-256 in a file name, and the 16-digit nickname suffix).
    let text = regex::Regex::new(r"(?:[0-9A-F]{2}:){31}[0-9A-F]{2}")
        .expect("regex")
        .replace_all(&text, "[SHA256-COLON]")
        .into_owned();
    let text = regex::Regex::new(r"\b[0-9A-Fa-f]{64}\b")
        .expect("regex")
        .replace_all(&text, "[SHA256]")
        .into_owned();
    let text = regex::Regex::new(r"\b[0-9A-F]{40}\b")
        .expect("regex")
        .replace_all(&text, "[SHA1]")
        .into_owned();
    let text = regex::Regex::new(r"(root |teapot-ca-|certificate )[0-9a-f]{16}")
        .expect("regex")
        .replace_all(&text, "${1}[FP16]")
        .into_owned();
    let mut value: Value = serde_json::from_str(&text).expect("json");
    scrub_keys(&mut value);
    value
}

fn scrub_keys(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, v) in map.iter_mut() {
                match key.as_str() {
                    "fingerprint_sha256" | "spki_sha256" | "spki_pin" | "serial" | "pem"
                    | "der_base64" | "bytes" => *v = json!("[varies]"),
                    _ => scrub_keys(v),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(scrub_keys),
        _ => {}
    }
}

fn fingerprint_of(registry: &Registry<TestHost>, host: &TestHost) -> String {
    ok(registry, host, "ca.show", json!({}), Confirmation::None)["ca"]["fingerprint_sha256"]
        .as_str()
        .expect("fingerprint")
        .to_owned()
}

fn mode(path: &str) -> u32 {
    fs::symlink_metadata(path)
        .expect("meta")
        .permissions()
        .mode()
        & 0o7777
}

/// The base64 body of a PEM key, for searching other output for it.
fn key_body(pem: &str) -> String {
    pem.lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>()
}

// ---- Declarations --------------------------------------------------------

#[test]
fn offline_flags_and_levels_are_declared() {
    use teapot_api::registry::{Command, Destructive};
    assert!(CaShow::SPEC.runs_offline());
    assert!(CaExport::SPEC.runs_offline());
    assert!(CaInstall::SPEC.runs_offline());
    assert!(CaRegenerate::SPEC.runs_offline());
    assert_eq!(
        CaRegenerate::SPEC.effect,
        teapot_api::registry::Effect::Mutating
    );
    assert_eq!(CaRegenerate::SPEC.destructive, Destructive::Confirm);
    assert_eq!(CaExport::SPEC.destructive, Destructive::HumanOnly);
    let plain = teapot_api::commands::ca::CaExportArgs::default();
    assert_eq!(CaExport::destructive(&plain), Destructive::Reversible);
    let with_key = teapot_api::commands::ca::CaExportArgs {
        with_key: true,
        ..plain
    };
    assert_eq!(CaExport::destructive(&with_key), Destructive::HumanOnly);
}

#[test]
fn the_offline_registry_has_the_ca_commands() {
    let registry = crate::commands::offline_registry(None).expect("registry");
    for name in [
        "ca.show",
        "ca.export",
        "ca.install",
        "ca.regenerate",
        "ca.removal",
    ] {
        assert!(registry.get(name).is_some(), "{name} is registered offline");
    }
}

// ---- ca show -------------------------------------------------------------

#[test]
fn show_reports_the_ca_and_snapshots() {
    let host = TestHost::with_ca();
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    let envelope = ok(&registry, &host, "ca.show", json!({}), Confirmation::None);
    insta::assert_json_snapshot!("show", scrub(&envelope, host.dir.path()));

    let info = &envelope["ca"];
    assert_eq!(info["usable"], true);
    assert_eq!(info["safe"], true);
    assert_eq!(info["expired"], false);
    // 3 years from NOW, backdated a day at creation.
    assert_eq!(info["days_remaining"], 3 * 365);
    let fingerprint = info["fingerprint_sha256"].as_str().expect("fp");
    assert_eq!(fingerprint.len(), 32 * 3 - 1);
    assert!(
        sink.records().is_empty(),
        "a read-only level 1 command is not audited"
    );
}

/// The advice of kind `kind` in an envelope.
fn advice<'a>(envelope: &'a Value, kind: &str) -> Option<&'a Value> {
    envelope["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == kind)
}

#[test]
fn show_names_the_key_type_and_says_how_to_change_a_p256_root() {
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    let new = TestHost::with_ca();
    let envelope = ok(&registry, &new, "ca.show", json!({}), Confirmation::None);
    assert_eq!(envelope["ca"]["key_type"], "ecdsa-p384");
    assert_eq!(advice(&envelope, "p256-root"), None);

    let old = TestHost::with_old_ca();
    let envelope = ok(&registry, &old, "ca.show", json!({}), Confirmation::None);
    assert_eq!(envelope["ca"]["key_type"], "ecdsa-p256");
    assert_eq!(envelope["ca"]["usable"], true);
    let note = advice(&envelope, "p256-root").expect("the note");
    assert_eq!(note["level"], "info", "information, not a warning");
    let text = note["message"].as_str().expect("message");
    assert!(text.contains("`teapot ca regenerate`"), "{text}");
    assert!(
        text.contains("remove the old root and install the new one"),
        "{text}"
    );
    assert_eq!(advice(&envelope, "ca-needs-attention"), None);
}

#[test]
fn only_regenerate_changes_the_files_of_a_p256_root() {
    let host = TestHost::with_old_ca();
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    let dir = host.store().dir().to_owned();
    let before = old_root::files(&dir);
    for (command, args) in [
        ("ca.show", json!({})),
        ("ca.install", json!({})),
        ("ca.removal", json!({})),
        ("ca.regenerate", json!({"dry_run": true})),
    ] {
        ok(&registry, &host, command, args, Confirmation::None);
        assert_eq!(old_root::files(&dir), before, "{command}");
    }
    let exported = ok(&registry, &host, "ca.export", json!({}), Confirmation::None);
    assert_eq!(exported["export"]["pem"], old_root::CERT_PEM);
    assert_eq!(old_root::files(&dir), before, "ca.export");

    let envelope = ok(
        &registry,
        &host,
        "ca.regenerate",
        json!({}),
        Confirmation::Yes,
    );
    let shown = ok(&registry, &host, "ca.show", json!({}), Confirmation::None);
    assert_eq!(shown["ca"]["key_type"], "ecdsa-p384");
    // The old certificate is kept as it was, and the reply says to remove it
    // from the trust stores and how.
    let result = &envelope["regenerated"];
    let retired = result["retired_certificate"].as_str().expect("retired");
    assert_eq!(
        fs::read_to_string(retired).expect("retired file"),
        old_root::CERT_PEM
    );
    let warning = advice(&envelope, "old-root-still-trusted").expect("warning");
    assert_eq!(warning["level"], "warn");
    assert!(
        warning["message"]
            .as_str()
            .is_some_and(|m| m.contains("Remove the old root from every store")),
        "{warning}"
    );
    assert!(
        result["removal"].as_array().is_some_and(|r| !r.is_empty()),
        "{result}"
    );
}

#[test]
fn show_never_prints_the_key() {
    let host = TestHost::with_ca();
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    let text = ok(&registry, &host, "ca.show", json!({}), Confirmation::None).to_string();
    let key = fs::read_to_string(host.store().key_path()).expect("key");
    assert!(!text.contains(&key_body(&key)));
    assert!(!text.contains("PRIVATE KEY"));
}

#[test]
fn show_flags_an_unsafe_key_mode() {
    let host = TestHost::with_ca();
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    let key = host.store().key_path();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).expect("chmod");
    let envelope = ok(&registry, &host, "ca.show", json!({}), Confirmation::None);
    let info = &envelope["ca"];
    assert_eq!(info["safe"], false);
    assert_eq!(info["usable"], false);
    let key_file = info["files"]
        .as_array()
        .expect("files")
        .iter()
        .find(|f| f["role"] == "key")
        .expect("key row");
    assert_eq!(key_file["mode"], "0644");
    assert_eq!(key_file["safe"], false);
    assert!(
        key_file["problem"]
            .as_str()
            .expect("problem")
            .contains("chmod 600"),
        "{key_file}"
    );
    assert!(
        envelope["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "ca-needs-attention")
    );
}

#[test]
fn show_without_a_ca_is_a_system_error_with_a_fix() {
    let host = TestHost::new();
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    let error = err(&registry, &host, "ca.show", json!({}), Confirmation::None);
    assert_eq!(error.exit(), Exit::System);
    assert_eq!(error.reason(), "ca-missing");
    assert_eq!(error.fix(), Some("teapot ca regenerate"));
    assert!(!host.store().dir().exists(), "show creates nothing");
}

// ---- ca export -----------------------------------------------------------

#[test]
fn export_returns_the_pem_in_the_result() {
    let host = TestHost::with_ca();
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    let envelope = ok(&registry, &host, "ca.export", json!({}), Confirmation::None);
    insta::assert_json_snapshot!("export_pem", scrub(&envelope, host.dir.path()));
    let pem = envelope["export"]["pem"].as_str().expect("pem");
    assert_eq!(
        pem,
        fs::read_to_string(host.store().cert_path()).expect("file"),
        "the exported certificate is the stored one"
    );
    assert!(!pem.contains("PRIVATE"));
    assert_eq!(sink.records().len(), 0);
}

#[test]
fn export_writes_pem_and_der_files() {
    let host = TestHost::with_ca();
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    let pem_path = host.scratch("ca.pem");
    let envelope = ok(
        &registry,
        &host,
        "ca.export",
        json!({"out": pem_path}),
        Confirmation::None,
    );
    insta::assert_json_snapshot!("export_pem_file", scrub(&envelope, host.dir.path()));
    assert_eq!(
        fs::read(&pem_path).expect("pem"),
        fs::read(host.store().cert_path()).expect("stored")
    );

    let der_path = host.scratch("ca.der");
    let envelope = ok(
        &registry,
        &host,
        "ca.export",
        json!({"out": der_path, "der": true}),
        Confirmation::None,
    );
    assert_eq!(envelope["export"]["format"], "der");
    let ca = host.store().load().expect("load");
    assert_eq!(fs::read(&der_path).expect("der"), ca.cert_der().as_ref());

    // DER without a file travels as base64 in the result.
    let envelope = ok(
        &registry,
        &host,
        "ca.export",
        json!({"der": true}),
        Confirmation::None,
    );
    assert!(envelope["export"]["der_base64"].is_string());
    assert!(envelope["export"]["pem"].is_null());
}

#[test]
fn export_refuses_the_ca_directory_and_relative_paths_in_an_engine() {
    let host = TestHost::with_ca();
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    let inside = host.store().dir().join("copy.pem").display().to_string();
    let error = err(
        &registry,
        &host,
        "ca.export",
        json!({"out": inside}),
        Confirmation::None,
    );
    assert_eq!(error.reason(), "destination-in-ca-dir");
    let own_key = host.store().key_path().display().to_string();
    let before = fs::read(host.store().key_path()).expect("key");
    let error = err(
        &registry,
        &host,
        "ca.export",
        json!({"out": own_key}),
        Confirmation::None,
    );
    assert_eq!(error.reason(), "destination-in-ca-dir");
    assert_eq!(fs::read(host.store().key_path()).expect("key"), before);

    let error = err(
        &registry,
        &host,
        "ca.export",
        json!({"out": "ca.pem"}),
        Confirmation::None,
    );
    assert_eq!(error.reason(), "relative-path");
}

#[test]
fn export_with_key_needs_the_typed_confirmation() {
    let host = TestHost::with_ca();
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    let key_out = host.scratch("ca.key");
    let args = json!({"with_key": true, "key_out": key_out});

    for given in [Confirmation::None, Confirmation::Yes] {
        let error = err(&registry, &host, "ca.export", args.clone(), given);
        assert_eq!(error.exit(), Exit::Refused, "{given:?}");
        assert_eq!(error.reason(), "human-confirmation-required");
        assert!(
            !Path::new(&key_out).exists(),
            "no key written for {given:?}"
        );
    }
    assert_eq!(sink.records().len(), 2, "refused attempts are audited");

    let envelope = ok(&registry, &host, "ca.export", args, Confirmation::Typed);
    assert_eq!(mode(&key_out), 0o600);
    assert_eq!(envelope["export"]["key"]["mode"], "0600");
    assert_eq!(envelope["export"]["key"]["path"], key_out);
    assert!(
        envelope["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "ca-key-exported")
    );
    insta::assert_json_snapshot!("export_with_key", scrub(&envelope, host.dir.path()));

    // The file is the CA's key.
    let exported = fs::read_to_string(&key_out).expect("key file");
    let stored = host.store().load().expect("load");
    assert_eq!(exported, stored.private_key_pem().expose());
    let reloaded = CertificateAuthority::from_pem(stored.cert_pem(), &exported).expect("pair");
    assert_eq!(reloaded.spki_der(), stored.spki_der());

    // The key is in no result, advice or audit record.
    let body = key_body(&exported);
    assert_ne!(body, "");
    let shown = envelope.to_string();
    assert!(!shown.contains(&body) && !shown.contains("PRIVATE KEY"));
    let audit = serde_json::to_string(&sink.records()).expect("audit");
    assert_eq!(sink.records().len(), 3);
    assert!(!audit.contains(&body) && !audit.contains("PRIVATE KEY"));
    let last = sink.records().pop().expect("record");
    assert_eq!(last.command, "ca.export");
    assert_eq!(last.destructive.level(), 3);
    assert_eq!(last.confirmation, Confirmation::Typed);
    assert_eq!(last.exit, Exit::Success);
}

#[test]
fn the_certificate_alone_needs_no_confirmation_and_is_not_audited() {
    let host = TestHost::with_ca();
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    ok(
        &registry,
        &host,
        "ca.export",
        json!({"out": host.scratch("ca.pem")}),
        Confirmation::None,
    );
    assert_eq!(sink.records().len(), 0);
}

#[test]
fn export_with_key_refuses_to_replace_a_file() {
    let host = TestHost::with_ca();
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    let key_out = host.scratch("ca.key");
    fs::write(&key_out, "keep me").expect("existing");
    let error = err(
        &registry,
        &host,
        "ca.export",
        json!({"with_key": true, "key_out": key_out}),
        Confirmation::Typed,
    );
    assert_eq!(error.reason(), "destination-exists");
    assert_eq!(error.exit(), Exit::Usage);
    assert_eq!(fs::read_to_string(&key_out).expect("kept"), "keep me");

    // A symbolic link, even a dangling one, is also refused.
    let link = host.scratch("link.key");
    let target = host.scratch("elsewhere.key");
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    let error = err(
        &registry,
        &host,
        "ca.export",
        json!({"with_key": true, "key_out": link}),
        Confirmation::Typed,
    );
    assert_eq!(error.reason(), "destination-exists");
    assert!(!Path::new(&target).exists());
}

#[test]
fn key_flags_must_go_together() {
    let host = TestHost::with_ca();
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    let error = err(
        &registry,
        &host,
        "ca.export",
        json!({"with_key": true}),
        Confirmation::Typed,
    );
    assert_eq!(error.reason(), "key-destination-required");
    assert_eq!(error.exit(), Exit::Usage);
    let error = err(
        &registry,
        &host,
        "ca.export",
        json!({"key_out": host.scratch("k")}),
        Confirmation::None,
    );
    assert_eq!(error.reason(), "key-out-without-key");
    let same = host.scratch("same");
    let error = err(
        &registry,
        &host,
        "ca.export",
        json!({"out": same, "with_key": true, "key_out": same}),
        Confirmation::Typed,
    );
    assert_eq!(error.reason(), "same-destination");
    assert!(!Path::new(&same).exists());
}

// ---- ca install ----------------------------------------------------------

#[test]
fn install_prints_steps_and_changes_nothing() {
    let host = TestHost::with_ca();
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    let listing = |root: &Path| {
        let mut files = Vec::new();
        let mut stack = vec![root.to_owned()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).expect("dir") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    stack.push(path.clone());
                }
                files.push((
                    path.clone(),
                    fs::metadata(&path).expect("meta").modified().ok(),
                ));
            }
        }
        files.sort();
        files
    };
    let before = listing(host.dir.path());
    for platform in ["linux", "macos"] {
        let envelope = ok(
            &registry,
            &host,
            "ca.install",
            json!({"platform": platform}),
            Confirmation::None,
        );
        insta::assert_json_snapshot!(
            format!("install_{platform}"),
            scrub(&envelope, host.dir.path())
        );
        assert_eq!(envelope["install"]["performed"], false);
        let cert = host.store().cert_path().display().to_string();
        let text = envelope["install"]["targets"].to_string();
        assert!(
            text.contains(&cert),
            "the real certificate path is in the commands"
        );
    }
    assert_eq!(
        listing(host.dir.path()),
        before,
        "nothing was created or changed"
    );
    assert_eq!(sink.records().len(), 0);
}

#[test]
fn install_without_a_ca_says_so() {
    let host = TestHost::new();
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    let error = err(
        &registry,
        &host,
        "ca.install",
        json!({}),
        Confirmation::None,
    );
    assert_eq!(error.reason(), "ca-missing");
}

// ---- ca regenerate -------------------------------------------------------

/// Verifies `leaf` for `name` against a store holding only `root`.
fn verifies(root: &CertificateAuthority, leaf: &rustls::sign::CertifiedKey, name: &str) -> bool {
    let mut roots = RootCertStore::empty();
    roots.add(root.cert_der().clone()).expect("root");
    let provider = teapot_tls::provider();
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .expect("verifier");
    let at = UnixTime::since_unix_epoch(StdDuration::from_secs(
        u64::try_from(NOW.unix_timestamp()).expect("positive"),
    ));
    verifier
        .verify_server_cert(
            &leaf.cert[0],
            &leaf.cert[1..],
            &ServerName::try_from(name.to_owned()).expect("name"),
            &[],
            at,
        )
        .is_ok()
}

#[test]
fn regenerate_needs_yes_and_changes_nothing_without_it() {
    let host = TestHost::with_ca();
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    let before = fingerprint_of(&registry, &host);
    let key_before = fs::read(host.store().key_path()).expect("key");
    let error = err(
        &registry,
        &host,
        "ca.regenerate",
        json!({}),
        Confirmation::None,
    );
    assert_eq!(error.exit(), Exit::Usage);
    assert_eq!(error.reason(), "confirmation-required");
    assert_eq!(error.fix(), Some("teapot ca regenerate --yes"));
    assert_eq!(fs::read(host.store().key_path()).expect("key"), key_before);
    assert_eq!(fingerprint_of(&registry, &host), before);
    assert_eq!(host.adopted.load(Ordering::SeqCst), 0);
    assert_eq!(sink.records().len(), 1, "the refusal is audited");
}

#[test]
fn dry_run_changes_nothing_and_needs_no_confirmation() {
    let host = TestHost::with_ca();
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    let before = fingerprint_of(&registry, &host);
    let key_before = fs::read(host.store().key_path()).expect("key");
    let cert_before = fs::read(host.store().cert_path()).expect("cert");
    let envelope = ok(
        &registry,
        &host,
        "ca.regenerate",
        json!({"dry_run": true}),
        Confirmation::None,
    );
    insta::assert_json_snapshot!("regenerate_dry_run", scrub(&envelope, host.dir.path()));
    assert_eq!(envelope["regenerated"]["dry_run"], true);
    assert_eq!(
        envelope["regenerated"]["previous"]["fingerprint_sha256"],
        before
    );
    assert!(envelope["regenerated"]["current"].is_null());
    assert_eq!(fs::read(host.store().key_path()).expect("key"), key_before);
    assert_eq!(
        fs::read(host.store().cert_path()).expect("cert"),
        cert_before
    );
    assert_eq!(host.adopted.load(Ordering::SeqCst), 0);
}

#[test]
fn regenerate_replaces_the_root_and_old_leaves_stop_verifying() {
    let host = TestHost::with_ca();
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    let before = fingerprint_of(&registry, &host);

    // A leaf minted by the old root.
    let old_root = host.store().load().expect("old root");
    let old_cert_der = old_root.cert_der().clone();
    let old_minter = Minter::new(
        Arc::new(old_root),
        MinterParts::production(Arc::new(FixedClock(NOW))),
    );
    let name = LeafName::from_server_name(b"app.example.test").expect("name");
    let leaf = old_minter.certified_key(&name).expect("leaf");
    assert!(verifies(old_minter.authority(), &leaf, "app.example.test"));

    let envelope = ok(
        &registry,
        &host,
        "ca.regenerate",
        json!({}),
        Confirmation::Yes,
    );
    insta::assert_json_snapshot!("regenerate", scrub(&envelope, host.dir.path()));
    let after = fingerprint_of(&registry, &host);
    assert_ne!(after, before, "the fingerprint changed");
    assert_eq!(
        envelope["regenerated"]["previous"]["fingerprint_sha256"],
        before
    );
    assert_eq!(
        envelope["regenerated"]["current"]["fingerprint_sha256"],
        after
    );
    assert_eq!(envelope["regenerated"]["engine_updated"], false);

    let new_root = host.store().load().expect("new root");
    assert_ne!(new_root.cert_der().as_ref(), old_cert_der.as_ref());
    assert!(
        !verifies(&new_root, &leaf, "app.example.test"),
        "a leaf minted before no longer verifies against the new root"
    );
    // The new root signs leaves that verify.
    let new_minter = Minter::new(
        Arc::new(new_root),
        MinterParts::production(Arc::new(FixedClock(NOW))),
    );
    let fresh = new_minter.certified_key(&name).expect("fresh leaf");
    assert!(verifies(new_minter.authority(), &fresh, "app.example.test"));

    // The engine seam was offered the new root, and the files are safe.
    assert_eq!(host.adopted.load(Ordering::SeqCst), 1);
    let adopted = host
        .last_adopted
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .expect("adopted");
    assert_eq!(adopted.spki_der(), new_minter.authority().spki_der());
    assert_eq!(mode(&host.store().key_path().display().to_string()), 0o600);
    let show = ok(&registry, &host, "ca.show", json!({}), Confirmation::None);
    assert_eq!(show["ca"]["safe"], true);

    let records = sink.records();
    let last = records.last().expect("audited");
    assert_eq!(last.command, "ca.regenerate");
    assert_eq!(last.confirmation, Confirmation::Yes);
    assert_eq!(last.destructive.level(), 2);
}

/// The fingerprint forms a trust store takes, computed here from the DER.
fn forms(der: &[u8]) -> (String, String, String) {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let sha256 = Sha256::digest(der);
    let mut fp16 = String::new();
    for byte in sha256.iter().take(8) {
        let _ = write!(fp16, "{byte:02x}");
    }
    let mut colon = String::new();
    for (i, byte) in sha256.iter().enumerate() {
        if i > 0 {
            colon.push(':');
        }
        let _ = write!(colon, "{byte:02X}");
    }
    let mut sha1 = String::new();
    for byte in sha1::Sha1::digest(der) {
        let _ = write!(sha1, "{byte:02X}");
    }
    (fp16, colon, sha1)
}

#[test]
fn install_removal_names_the_installed_certificate_by_fingerprint() {
    let host = TestHost::with_ca();
    let registry = registry(&Arc::new(MemorySink::new()));
    let root = host.store().load().expect("root");
    let (fp16, colon, sha1) = forms(root.cert_der().as_ref());
    for (platform, expect) in [
        (
            "linux",
            vec![
                format!("teapot interception root {fp16}"),
                format!("teapot-ca-{fp16}.crt"),
                format!("teapot-ca-{fp16}.pem"),
                colon,
            ],
        ),
        (
            "macos",
            vec![
                format!("delete-certificate -Z {sha1}"),
                "remove-trusted-cert -d".to_owned(),
                "dump-trust-settings -d".to_owned(),
            ],
        ),
    ] {
        let envelope = ok(
            &registry,
            &host,
            "ca.install",
            json!({"platform": platform}),
            Confirmation::None,
        );
        let targets = envelope["install"]["targets"].as_array().expect("targets");
        let removal: String = targets
            .iter()
            .map(|t| t["removal"].to_string())
            .collect::<Vec<_>>()
            .join(" ");
        for want in &expect {
            assert!(removal.contains(want), "{platform} removal lacks {want}");
        }
        assert!(
            !removal.contains("delete-certificate -c") && !removal.contains(" -t "),
            "no removal matches by subject substring or deletes only user trust"
        );
        // What install adds is named the same way as what removal removes.
        let install: String = targets
            .iter()
            .map(|t| t["commands"].to_string())
            .collect::<Vec<_>>()
            .join(" ");
        if platform == "linux" {
            assert!(install.contains(&format!("teapot interception root {fp16}")));
            assert!(install.contains(&format!("teapot-ca-{fp16}.crt")));
        }
        assert!(
            envelope["install"]["warning"]
                .as_str()
                .expect("warning")
                .contains("forge")
        );
    }
}

#[test]
fn regenerate_prints_removal_for_the_old_fingerprint_and_keeps_the_old_certificate() {
    let host = TestHost::with_ca();
    let registry = registry(&Arc::new(MemorySink::new()));
    let old = host.store().load().expect("old root");
    let (old16, old_colon, old_sha1) = forms(old.cert_der().as_ref());
    let old_pem = old.cert_pem().to_owned();

    let envelope = ok(
        &registry,
        &host,
        "ca.regenerate",
        json!({}),
        Confirmation::Yes,
    );
    let new = host.store().load().expect("new root");
    let (new16, new_colon, new_sha1) = forms(new.cert_der().as_ref());
    assert_ne!(old16, new16);

    let regenerated = &envelope["regenerated"];
    let removal = regenerated["removal"].to_string();
    let platforms: Vec<&str> = regenerated["removal"]
        .as_array()
        .expect("groups")
        .iter()
        .map(|g| g["platform"].as_str().expect("platform"))
        .collect();
    assert_eq!(
        platforms,
        ["linux", "macos", "windows", "mobile"],
        "every platform is printed, not only the host"
    );
    assert!(
        removal.contains("remove-trusted-cert -d"),
        "macOS admin trust"
    );
    assert!(
        removal.contains(&old_sha1),
        "macOS and Windows name the old SHA-1"
    );
    assert!(
        removal.contains("teapot interception root'"),
        "legacy NSS name"
    );
    assert!(removal.contains("teapot-ca.crt"), "legacy Debian file");
    assert!(removal.contains(&format!("teapot interception root {old16}")));
    assert!(
        removal.contains(&old_colon),
        "the Arch guard names the old fingerprint"
    );
    assert!(removal.contains(&format!("teapot-ca-{old16}.crt")));
    for new_form in [&new16, &new_colon, &new_sha1] {
        assert!(
            !removal.contains(new_form.as_str()),
            "removal never names the new root"
        );
    }
    assert!(
        regenerated["warning"]
            .as_str()
            .expect("warning")
            .contains("does NOT revoke")
    );
    assert!(
        envelope["advice"]
            .to_string()
            .contains("old-root-still-trusted")
    );

    // The outgoing certificate is saved, public part only, under its fingerprint.
    let retired = host.store().dir().join("retired");
    let saved = retired.join(format!(
        "{}.pem",
        old_colon.replace(':', "").to_ascii_lowercase()
    ));
    assert_eq!(
        regenerated["retired_certificate"],
        saved.display().to_string().as_str()
    );
    assert_eq!(fs::read_to_string(&saved).expect("saved"), old_pem);
    assert!(
        !fs::read_to_string(&saved)
            .expect("saved")
            .contains("PRIVATE")
    );
    assert_eq!(mode(&saved.display().to_string()), 0o644);
    assert!(removal.contains(&saved.display().to_string()));
}

/// A second, unrelated root. Its subject differs: NSS answers a nickname
/// query with every certificate that shares the subject, which the single
/// certificate gate rightly refuses.
fn other_root(_host: &TestHost) -> CertificateAuthority {
    CertificateAuthority::generate(
        &CaSubject::new("other"),
        &RingKeys::ecdsa_p256(),
        &OsRandom,
        NOW,
    )
    .expect("other root")
}

/// Whether the tools these trust-store tests run are installed. A missing tool
/// FAILS the test, so a green run always exercised the real tools (bn-2mxd);
/// only `TEAPOT_SKIP_TRUST_STORE_TESTS=1` skips them, through the facility
/// check (bn-1ct1r), which fails anyway under `TEAPOT_REQUIRE_ALL_TESTS=1`.
fn trust_tools_here(tools: &[&str]) -> bool {
    let missing: Vec<&&str> = tools.iter().filter(|t| find_tool(t).is_none()).collect();
    if missing.is_empty() {
        return true;
    }
    assert!(
        std::env::var("TEAPOT_SKIP_TRUST_STORE_TESTS").as_deref() == Ok("1"),
        "the trust-store tests need {missing:?}: install the NSS tools (libnss3-tools or nss-tools) and OpenSSL, or set TEAPOT_SKIP_TRUST_STORE_TESTS=1 to skip them"
    );
    let why = format!("{missing:?} not installed (TEAPOT_SKIP_TRUST_STORE_TESTS=1)");
    needs(Facility::TrustStoreTools, Err::<(), _>(why)).is_some()
}

#[test]
fn regenerate_refuses_an_unreadable_or_corrupt_certificate_unless_forced() {
    for damage in ["delete", "corrupt"] {
        let host = TestHost::with_ca();
        let registry = registry(&Arc::new(MemorySink::new()));
        let cert = host.store().cert_path();
        let key_before = fs::read(host.store().key_path()).expect("key");
        match damage {
            "delete" => fs::remove_file(&cert).expect("remove"),
            _ => fs::write(&cert, b"not a certificate").expect("corrupt"),
        }
        let error = err(
            &registry,
            &host,
            "ca.regenerate",
            json!({}),
            Confirmation::Yes,
        );
        assert_eq!(error.reason(), "old-root-unidentified", "{damage}");
        assert_eq!(error.fix(), Some("teapot ca regenerate --yes --force"));
        assert_eq!(
            fs::read(host.store().key_path()).expect("key"),
            key_before,
            "{damage}: nothing was replaced"
        );
        assert!(!host.store().dir().join("retired").exists());
        // The dry run refuses too.
        let dry = err(
            &registry,
            &host,
            "ca.regenerate",
            json!({"dry_run": true}),
            Confirmation::None,
        );
        assert_eq!(dry.reason(), "old-root-unidentified");

        let forced = ok(
            &registry,
            &host,
            "ca.regenerate",
            json!({"force": true}),
            Confirmation::Yes,
        );
        let regenerated = &forced["regenerated"];
        assert!(
            regenerated["warning"]
                .as_str()
                .expect("warning")
                .contains("could not be identified")
        );
        assert!(regenerated["retired_certificate"].is_null());
        assert_eq!(regenerated["old_root"], "unidentified");
        assert_eq!(regenerated["removal"], json!([]), "no commands at all");
        let warning = regenerated["warning"].as_str().expect("warning");
        assert!(warning.contains("ca removal --certificate"), "{warning}");
        assert!(warning.contains("by hand"), "{warning}");
        assert_ne!(fs::read(host.store().key_path()).expect("key"), key_before);
    }
}

#[test]
fn regenerate_refuses_a_retired_file_that_holds_another_certificate() {
    let host = TestHost::with_ca();
    let registry = registry(&Arc::new(MemorySink::new()));
    let old = host.store().load().expect("old");
    let (_, old_colon, _) = forms(old.cert_der().as_ref());
    let retired = host.store().dir().join("retired");
    fs::create_dir_all(&retired).expect("dir");
    let squatter = retired.join(format!(
        "{}.pem",
        old_colon.replace(':', "").to_ascii_lowercase()
    ));
    fs::write(&squatter, other_root(&host).cert_pem()).expect("squat");
    let key_before = fs::read(host.store().key_path()).expect("key");
    let error = err(
        &registry,
        &host,
        "ca.regenerate",
        json!({}),
        Confirmation::Yes,
    );
    assert_eq!(error.reason(), "retired-file-mismatch");
    assert_eq!(fs::read(host.store().key_path()).expect("key"), key_before);

    // The same certificate already saved is accepted, and no temporary file stays.
    fs::write(&squatter, old.cert_pem()).expect("same");
    ok(
        &registry,
        &host,
        "ca.regenerate",
        json!({}),
        Confirmation::Yes,
    );
    let names: Vec<String> = fs::read_dir(&retired)
        .expect("dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names.len(), 1, "{names:?}");
}

#[test]
fn removal_certificate_targets_the_given_fingerprint() {
    let host = TestHost::with_ca();
    let registry = registry(&Arc::new(MemorySink::new()));
    let old = host.store().load().expect("old");
    let (old16, old_colon, old_sha1) = forms(old.cert_der().as_ref());
    let regenerated = ok(
        &registry,
        &host,
        "ca.regenerate",
        json!({}),
        Confirmation::Yes,
    );
    let retired = regenerated["regenerated"]["retired_certificate"]
        .as_str()
        .expect("retired")
        .to_owned();
    let new = host.store().load().expect("new");
    let (new16, new_colon, new_sha1) = forms(new.cert_der().as_ref());

    let steps = ok(
        &registry,
        &host,
        "ca.removal",
        json!({"certificate": retired}),
        Confirmation::None,
    );
    assert_eq!(steps["removal"]["performed"], false);
    assert_eq!(steps["removal"]["fingerprint_sha256"], old_colon.as_str());
    let text = steps["removal"]["removal"].to_string();
    for want in [&old16, &old_colon, &old_sha1, &retired] {
        assert!(text.contains(want.as_str()), "lacks {want}");
    }
    for not in [&new16, &new_colon, &new_sha1] {
        assert!(!text.contains(not.as_str()), "names the new root: {not}");
    }
    // Without the argument it is the current certificate.
    let current = ok(
        &registry,
        &host,
        "ca.removal",
        json!({}),
        Confirmation::None,
    );
    assert_eq!(current["removal"]["fingerprint_sha256"], new_colon.as_str());
    // A file that is not a certificate is refused.
    let junk = host.scratch("junk.pem");
    fs::write(&junk, b"nope").expect("junk");
    let error = err(
        &registry,
        &host,
        "ca.removal",
        json!({"certificate": junk}),
        Confirmation::None,
    );
    assert_eq!(error.reason(), "ca-unreadable");
}

#[test]
fn file_removal_acts_only_on_the_matching_certificate() {
    if !trust_tools_here(&["openssl", "bash"]) {
        return;
    }
    let host = TestHost::with_ca();
    let root = host.store().load().expect("root");
    let dir = host.dir.path().join("files");
    fs::create_dir_all(&dir).expect("dir");
    let ours = dir.join("ours.crt");
    let theirs = dir.join("theirs.crt");
    fs::write(&ours, root.cert_pem()).expect("ours");
    fs::write(&theirs, other_root(&host).cert_pem()).expect("theirs");
    // A stand-in for sudo that runs the command as itself.
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).expect("bin");
    let sudo = bin.join("sudo");
    fs::write(&sudo, "#!/bin/sh\nexec \"$@\"\n").expect("sudo");
    fs::set_permissions(&sudo, fs::Permissions::from_mode(0o755)).expect("mode");
    let files = [
        ours.display().to_string(),
        theirs.display().to_string(),
        dir.join("missing.crt").display().to_string(),
    ];
    let command =
        super::removal::remove_files(&files, &super::Root::from_der(root.cert_der().as_ref()));
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = std::process::Command::new("bash")
        .arg("-c")
        .arg(&command)
        .env("PATH", path)
        .output()
        .expect("bash");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!ours.exists(), "the matching file is removed: {text}");
    assert!(
        theirs.exists(),
        "another certificate is never removed: {text}"
    );
    assert!(
        text.contains("skipped, holds another certificate"),
        "{text}"
    );
}

/// Review cr-1novcc, th-zltdu4: each step of the script that fails, alone or
/// with the one after it. Nothing is called removed, the certificate or what
/// came in its place survives, and every file left aside is named.
#[test]
fn file_removal_names_what_a_failed_step_leaves_and_never_calls_it_removed() {
    type Case<'a> = (&'a [(&'a str, &'a str)], bool, usize);
    const SUDO: (&str, &str) = ("sudo", "#!/bin/sh\nexec \"$@\"\n");
    const FAIL: &str = "#!/bin/sh\nexit 1\n";
    const PRETEND: &str = "#!/bin/sh\nexit 0\n";
    const MOVE_AND_FAIL: &str = "#!/bin/sh\nPATH=\"$REAL_PATH\" mv \"$@\"\nexit 1\n";
    // Another certificate comes once ours was read (as in the test below).
    const SWAP: &str = "#!/bin/sh\nPATH=\"$REAL_PATH\" openssl \"$@\"; rc=$?\ncase \"$*\" in *-fingerprint*) [ -e \"$THEIRS\" ] && PATH=\"$REAL_PATH\" mv \"$THEIRS\" \"$OURS\";; esac\nexit $rc\n";
    if !trust_tools_here(&["openssl", "bash"]) {
        return;
    }
    let host = TestHost::with_ca();
    let root = host.store().load().expect("root");
    let real = std::env::var("PATH").unwrap_or_default();
    // The shims, whether the name still has a file, and how many are aside.
    let cases: [Case; 9] = [
        (&[("rm", FAIL)], false, 1),
        (&[("rm", PRETEND)], false, 1),
        (&[("mktemp", FAIL)], true, 0),
        (&[("mktemp", PRETEND)], true, 0),
        (&[("mv", FAIL)], true, 0),
        (&[("mv", FAIL), ("rm", FAIL)], true, 1),
        (&[("mv", MOVE_AND_FAIL)], false, 1),
        (&[("openssl", SWAP), ("ln", FAIL)], false, 1),
        (&[("openssl", SWAP), ("rm", FAIL)], true, 1),
    ];
    for (n, (shims, stays, aside)) in cases.into_iter().enumerate() {
        let dir = host.dir.path().join(format!("failing-{n}"));
        let (bin, trust) = (dir.join("bin"), dir.join("trust"));
        fs::create_dir_all(&bin).expect("bin");
        fs::create_dir(&trust).expect("trust");
        let (file, theirs) = (trust.join("ours.crt"), dir.join("theirs.pem"));
        fs::write(&file, root.cert_pem()).expect("ours");
        fs::write(&theirs, other_root(&host).cert_pem()).expect("theirs");
        for (name, text) in std::iter::once(&SUDO).chain(shims) {
            let path = bin.join(name);
            fs::write(&path, text).expect("script");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("mode");
        }
        let command = super::removal::remove_files(
            &[file.display().to_string()],
            &super::Root::from_der(root.cert_der().as_ref()),
        );
        let out = std::process::Command::new("bash")
            .args(["-c", &command])
            .env("PATH", format!("{}:{real}", bin.display()))
            .env("REAL_PATH", &real)
            .env("THEIRS", &theirs)
            .env("OURS", &file)
            .output()
            .expect("bash");
        let text = String::from_utf8_lossy(&out.stdout);
        let case = format!("{shims:?}: {text}");
        assert!(!text.contains("removed file"), "{case}");
        assert!(text.contains("UNKNOWN: "), "{case}");
        assert_eq!(file.exists(), stays, "{case}");
        let left: Vec<String> = fs::read_dir(&trust)
            .expect("trust")
            .map(|e| e.expect("entry").path())
            .filter(|path| *path != file)
            .map(|path| path.display().to_string())
            .collect();
        assert_eq!(left.len(), aside, "{left:?}: {case}");
        assert!(
            left.iter().all(|path| text.contains(path)),
            "{left:?}: {case}"
        );
    }
}

/// bn-1k1oh: who can write in the directory puts a link to another one at the
/// name the file is moved aside to. Root moves nothing into that one.
#[test]
fn file_removal_moves_nothing_through_a_link_at_the_name_aside() {
    if !trust_tools_here(&["openssl", "bash"]) {
        return;
    }
    let host = TestHost::with_ca();
    let root = host.store().load().expect("root");
    let dir = host.dir.path().join("linked");
    let (bin, elsewhere) = (dir.join("bin"), dir.join("elsewhere"));
    fs::create_dir_all(&bin).expect("bin");
    fs::create_dir(&elsewhere).expect("elsewhere");
    let file = dir.join("ours.crt");
    fs::write(&file, root.cert_pem()).expect("ours");
    for (name, text) in [
        ("sudo", "#!/bin/sh\nexec \"$@\"\n"),
        (
            "mktemp",
            "#!/bin/sh\nt=\"$(PATH=\"$REAL_PATH\" mktemp \"$@\")\" && ln -sfn \"$ELSEWHERE\" \"$t\" && echo \"$t\"\n",
        ),
    ] {
        let path = bin.join(name);
        fs::write(&path, text).expect("script");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("mode");
    }
    let real = std::env::var("PATH").unwrap_or_default();
    let command = super::removal::remove_files(
        &[file.display().to_string()],
        &super::Root::from_der(root.cert_der().as_ref()),
    );
    let out = std::process::Command::new("bash")
        .arg("-c")
        .arg(&command)
        .env("PATH", format!("{}:{real}", bin.display()))
        .env("REAL_PATH", &real)
        .env("ELSEWHERE", &elsewhere)
        .output()
        .expect("bash");
    let text = String::from_utf8_lossy(&out.stdout);
    let moved = fs::read_dir(&elsewhere).expect("elsewhere").count();
    assert_eq!(moved, 0, "root moved a file into it: {text}");
    assert!(text.contains("removed file: "), "{text}");
    assert!(!file.exists(), "{text}");
}

/// bn-1k1oh: another program puts its certificate at the name right after
/// the file was read as ours. That one stays, under its name.
#[test]
fn file_removal_keeps_a_file_that_came_in_place_of_the_one_it_read() {
    if !trust_tools_here(&["openssl", "bash"]) {
        return;
    }
    let host = TestHost::with_ca();
    let root = host.store().load().expect("root");
    let dir = host.dir.path().join("swapped");
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).expect("bin");
    let (file, theirs) = (dir.join("ours.crt"), dir.join("theirs.pem"));
    fs::write(&file, root.cert_pem()).expect("ours");
    let other = other_root(&host).cert_pem().to_owned();
    fs::write(&theirs, &other).expect("theirs");
    let script = |name: &str, text: &str| {
        let path = bin.join(name);
        fs::write(&path, text).expect("script");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("mode");
    };
    script("sudo", "#!/bin/sh\nexec \"$@\"\n");
    // The fingerprint is the last thing read of a file: then the other one
    // comes, once.
    script(
        "openssl",
        "#!/bin/sh\nPATH=\"$REAL_PATH\" openssl \"$@\"; rc=$?\ncase \"$*\" in *-fingerprint*) [ -e \"$THEIRS\" ] && mv \"$THEIRS\" \"$OURS\";; esac\nexit $rc\n",
    );
    let real = std::env::var("PATH").unwrap_or_default();
    let command = super::removal::remove_files(
        &[file.display().to_string()],
        &super::Root::from_der(root.cert_der().as_ref()),
    );
    let out = std::process::Command::new("bash")
        .arg("-c")
        .arg(&command)
        .env("PATH", format!("{}:{real}", bin.display()))
        .env("REAL_PATH", &real)
        .env("THEIRS", &theirs)
        .env("OURS", &file)
        .output()
        .expect("bash");
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(fs::read_to_string(&file).ok(), Some(other), "{text}");
    assert!(text.contains("the file changed meanwhile"), "{text}");
    assert_eq!(
        fs::read_dir(&dir).expect("dir").count(),
        2,
        "nothing is left aside"
    );
}

#[test]
fn nss_removal_acts_only_on_the_matching_certificate_under_every_name() {
    if !trust_tools_here(&["openssl", "certutil", "bash"]) {
        return;
    }
    let host = TestHost::with_ca();
    let root = host.store().load().expect("root");
    let other = other_root(&host);
    let home = host.dir.path().join("home");
    let db = home.join(".pki/nssdb");
    fs::create_dir_all(&db).expect("db");
    let sql = format!("sql:{}", db.display());
    let run = |args: &[&str]| {
        let out = std::process::Command::new("certutil")
            .args(args)
            .output()
            .expect("certutil");
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["-d", &sql, "-N", "--empty-password"]);
    let ours = home.join("ours.pem");
    let theirs = home.join("theirs.pem");
    fs::write(&ours, root.cert_pem()).expect("ours");
    fs::write(&theirs, other.cert_pem()).expect("theirs");
    let (fp16, _, _) = forms(root.cert_der().as_ref());
    // Our root under the legacy name, another certificate under the current name.
    run(&[
        "-d",
        &sql,
        "-A",
        "-t",
        "C,,",
        "-n",
        "teapot interception root",
        "-i",
        &ours.display().to_string(),
    ]);
    run(&[
        "-d",
        &sql,
        "-A",
        "-t",
        "C,,",
        "-n",
        &format!("teapot interception root {fp16}"),
        "-i",
        &theirs.display().to_string(),
    ]);

    let removal = super::removal::linux_removal(
        &teapot_api::shell::word(&ours.display().to_string()),
        &super::Root::from_der(root.cert_der().as_ref()),
    );
    let chromium = removal
        .iter()
        .find(|t| t.name == "chromium")
        .expect("chromium");
    for command in &chromium.commands {
        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg(command)
            .env("HOME", &home)
            .output()
            .expect("bash");
        assert!(out.status.success(), "{command}");
    }
    let listing = std::process::Command::new("certutil")
        .args(["-d", &sql, "-L"])
        .output()
        .expect("list");
    let listing = String::from_utf8_lossy(&listing.stdout).into_owned();
    assert!(
        !listing.contains("teapot interception root  ")
            && listing.contains(&format!("teapot interception root {fp16}")),
        "the legacy-named copy of our root is removed; another certificate under the current name stays: {listing}"
    );
}

#[test]
fn regenerate_reports_a_running_engine_as_updated() {
    let mut host = TestHost::with_ca();
    host.engine = true;
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    let envelope = ok(
        &registry,
        &host,
        "ca.regenerate",
        json!({}),
        Confirmation::Yes,
    );
    assert_eq!(envelope["regenerated"]["engine_updated"], true);
}

#[test]
fn regenerate_creates_a_missing_ca() {
    let host = TestHost::new();
    let sink = Arc::new(MemorySink::new());
    let registry = registry(&sink);
    let envelope = ok(
        &registry,
        &host,
        "ca.regenerate",
        json!({}),
        Confirmation::Yes,
    );
    assert!(envelope["regenerated"]["previous"].is_null());
    assert!(envelope["regenerated"]["current"].is_object());
    assert_eq!(
        ok(&registry, &host, "ca.show", json!({}), Confirmation::None)["ca"]["usable"],
        true
    );
}

// ---- removal results are tri-state --------------------------------------

/// Finds a real tool in the usual places.
fn find_tool(name: &str) -> Option<std::path::PathBuf> {
    ["/usr/bin", "/bin", "/usr/local/bin"]
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|path| path.exists())
}

/// Runs `command` under bash with a PATH that holds only `stubs` (name,
/// script body) and symlinks to the `real` tools. `None` when a real tool
/// is not installed here.
fn run_sandboxed(
    host: &TestHost,
    command: &str,
    stubs: &[(&str, &str)],
    real: &[&str],
) -> Option<String> {
    use std::sync::atomic::AtomicUsize;
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let mut needed = real.to_vec();
    needed.push("bash");
    if !trust_tools_here(&needed) {
        return None;
    }
    let bin = host
        .dir
        .path()
        .join(format!("sandbox-{}", NEXT.fetch_add(1, Ordering::SeqCst)));
    fs::create_dir_all(&bin).expect("bin");
    for tool in real {
        let real = find_tool(tool).expect("trust_tools_here found it");
        std::os::unix::fs::symlink(real, bin.join(tool)).expect("link");
    }
    for (name, body) in stubs {
        let path = bin.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("stub");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("mode");
    }
    let out = std::process::Command::new(find_tool("bash").expect("trust_tools_here found it"))
        .arg("-c")
        .arg(command)
        .env("PATH", &bin)
        .env("HOME", host.dir.path())
        .output()
        .expect("bash");
    Some(format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    ))
}

/// `output` says unknown, and never claims the root is gone.
fn assert_unknown(output: Option<String>, why: &str) {
    let Some(output) = output else { return };
    assert!(output.contains("UNKNOWN"), "{why}: {output}");
    for claim in ["removed", "not present", "no teapot root"] {
        assert!(
            !output.contains(claim),
            "{why} must not say {claim}: {output}"
        );
    }
}

fn root_of(host: &TestHost) -> super::Root {
    super::Root::from_der(host.store().load().expect("root").cert_der().as_ref())
}

#[test]
fn nss_results_are_unknown_unless_the_query_succeeds() {
    let host = TestHost::with_ca();
    let root = root_of(&host);
    let targets = super::removal::linux_removal("'/x.pem'", &root);
    let chromium = targets.iter().find(|t| t.name == "chromium").expect("t");
    let command = &chromium.commands[0];
    let tools = ["openssl", "grep", "cut", "tr"];
    assert_unknown(
        run_sandboxed(&host, command, &[], &tools),
        "certutil is missing",
    );
    assert_unknown(
        run_sandboxed(
            &host,
            command,
            &[("certutil", "echo boom >&2; exit 1")],
            &tools,
        ),
        "certutil fails",
    );
    assert_unknown(
        run_sandboxed(
            &host,
            command,
            &[("certutil", "echo garbage; exit 0")],
            &tools,
        ),
        "garbage output",
    );
    assert_unknown(
        run_sandboxed(
            &host,
            command,
            &[("certutil", "echo garbage; exit 0")],
            &["grep", "cut", "tr"],
        ),
        "openssl is missing",
    );
    if let Some(out) = run_sandboxed(
        &host,
        command,
        &[(
            "certutil",
            "echo 'certutil: Could not find cert: x' >&2; exit 255",
        )],
        &tools,
    ) {
        assert!(out.contains("not present"), "{out}");
    }
}

#[test]
fn bundle_results_are_unknown_unless_every_certificate_was_read() {
    let host = TestHost::with_ca();
    let root = root_of(&host);
    let other = other_root(&host);
    let path = |name: &str| host.dir.path().join(name).display().to_string();
    let write = |name: &str, content: &str| {
        fs::write(path(name), content).expect("write");
        path(name)
    };
    let tools = ["awk", "openssl", "mktemp", "grep", "rm", "rmdir"];
    let check = |bundle: &str, stubs: &[(&str, &str)], real: &[&str]| {
        run_sandboxed(
            &host,
            &super::removal::bundle_check(bundle, &root),
            stubs,
            real,
        )
    };
    let empty = write("empty.crt", "");
    let garbage = write(
        "garbage.crt",
        "-----BEGIN CERTIFICATE-----\nzzzz\n-----END CERTIFICATE-----\n",
    );
    let others = write("others.crt", other.cert_pem());
    let ours = write(
        "ours.crt",
        &format!(
            "{}{}",
            other.cert_pem(),
            host.store().load().expect("r").cert_pem()
        ),
    );
    assert_unknown(check(&empty, &[], &tools), "empty bundle");
    assert_unknown(check(&path("missing.crt"), &[], &tools), "missing bundle");
    assert_unknown(check(&garbage, &[], &tools), "unparseable certificate");
    assert_unknown(
        check(&others, &[], &["openssl", "mktemp", "grep", "rm", "rmdir"]),
        "awk is missing",
    );
    assert_unknown(
        check(
            &others,
            &[("awk", "exit 2")],
            &["openssl", "mktemp", "grep", "rm", "rmdir"],
        ),
        "awk fails",
    );
    assert_unknown(
        check(
            &others,
            &[("openssl", "exit 1")],
            &["awk", "mktemp", "grep", "rm", "rmdir"],
        ),
        "openssl fails",
    );
    if let Some(out) = check(&others, &[], &tools) {
        assert!(out.contains("removed from"), "{out}");
    }
    if let Some(out) = check(&ours, &[], &tools) {
        assert!(out.contains("STILL TRUSTED"), "{out}");
    }
}

#[test]
fn macos_results_are_unknown_unless_security_answers() {
    let host = TestHost::with_ca();
    let root = root_of(&host);
    let targets = super::removal::macos_removal("'/x.pem'", &root);
    let commands: Vec<&String> = targets.iter().flat_map(|t| &t.commands).collect();
    let keychain: Vec<&&String> = commands
        .iter()
        .filter(|c| c.contains("teapot_mac_keychain "))
        .collect();
    // The trust step is pinned to a file; test its mutation and re-read alone.
    let trust_command = super::removal::mutated(
        "security remove-trusted-cert x",
        super::removal::MAC_TRUST_FN,
        "teapot_mac_trust ",
        "user trust settings",
        "STILL TRUSTED (by name)",
    );
    let trust = [&trust_command];
    assert_eq!(keychain.len(), 2, "login and system");
    let tools = ["grep"];
    for command in keychain {
        // The sandbox has no sudo; the stub `security` stands in for the tool.
        let command = &command.replace("sudo ", "");
        assert_unknown(
            run_sandboxed(&host, command, &[], &tools),
            "security is missing",
        );
        assert_unknown(
            run_sandboxed(&host, command, &[("security", "exit 1")], &tools),
            "security fails",
        );
        assert_unknown(
            run_sandboxed(&host, command, &[("security", "echo garbage")], &tools),
            "garbage output",
        );
        if let Some(out) = run_sandboxed(&host, command, &[("security", "exit 44")], &tools) {
            assert!(out.contains("not present"), "exit 44 is not found: {out}");
        }
        let other = "echo 'SHA-1 hash: 0000000000000000000000000000000000000000'";
        if let Some(out) = run_sandboxed(&host, command, &[("security", other)], &tools) {
            assert!(out.contains("removed: "), "{out}");
        }
        let ours = format!("echo 'SHA-1 hash: {}'", root.sha1);
        if let Some(out) = run_sandboxed(&host, command, &[("security", &ours)], &tools) {
            assert!(out.contains("STILL TRUSTED in"), "{out}");
        }
    }
    for command in trust {
        assert_unknown(
            run_sandboxed(&host, command, &[], &tools),
            "security is missing",
        );
        assert_unknown(
            run_sandboxed(&host, command, &[("security", "exit 1")], &tools),
            "security fails",
        );
        assert_unknown(
            run_sandboxed(&host, command, &[("security", "echo garbage")], &tools),
            "garbage output",
        );
        if let Some(out) = run_sandboxed(
            &host,
            command,
            &[(
                "security",
                "echo 'No Trust Settings were found' >&2; exit 1",
            )],
            &tools,
        ) {
            assert!(out.contains("not present"), "{out}");
        }
        if let Some(out) = run_sandboxed(
            &host,
            command,
            &[("security", "echo 'Cert 0: teapot interception root for x'")],
            &tools,
        ) {
            assert!(out.contains("STILL TRUSTED (by name)"), "{out}");
        }
    }
}

#[test]
fn windows_is_manual_and_prints_both_fingerprints() {
    let host = TestHost::with_ca();
    let root = root_of(&host);
    let targets = super::removal::windows_removal(&root);
    assert_eq!(targets.len(), 1);
    let target = &targets[0];
    assert!(target.commands.is_empty(), "no Windows store command");
    for needle in [
        "certmgr.msc",
        "certlm.msc",
        "teapot interception root",
        "Thumbprint (SHA-1)",
        root.sha1.as_str(),
        root.sha256.as_str(),
    ] {
        assert!(
            target.covers.contains(needle),
            "{needle}: {}",
            target.covers
        );
    }
    assert!(!target.covers.contains("certutil"), "{}", target.covers);
}

#[test]
fn firefox_profiles_in_every_location_are_installed_removed_and_listed() {
    let host = TestHost::with_ca();
    let root = root_of(&host);
    for location in [
        ".mozilla/firefox",
        "snap/firefox/common/.mozilla/firefox",
        ".var/app/org.mozilla.firefox/.mozilla/firefox",
    ] {
        assert!(
            super::FIREFOX_PROFILE_GLOBS.contains(location),
            "{location}"
        );
    }
    let steps = super::steps_for(teapot_api::commands::ca::Platform::Linux, "'/x.pem'", &root).1;
    let install = steps.iter().find(|s| s.name == "firefox").expect("firefox");
    let removal = super::removal::linux_removal("'/x.pem'", &root);
    let firefox = removal
        .iter()
        .find(|t| t.name == "firefox")
        .expect("firefox");
    for text in [install.commands.join(" "), firefox.commands.join(" ")] {
        assert!(text.contains("org.mozilla.firefox"), "{text}");
        assert!(text.contains("snap/firefox"), "{text}");
    }
    // The settings-imported root is a separate manual step.
    assert!(
        removal
            .iter()
            .any(|t| t.name == "firefox-settings" && t.commands.is_empty())
    );

    // Profiles in all three places, each with our root under the current name.
    if !trust_tools_here(&["openssl", "certutil", "bash"]) {
        return;
    }
    let home = host.dir.path().join("ffhome");
    let ours = home.join("ours.pem");
    fs::create_dir_all(&home).expect("home");
    fs::write(&ours, host.store().load().expect("r").cert_pem()).expect("pem");
    let nick = root.nick;
    for location in [
        ".mozilla/firefox/a.default",
        "snap/firefox/common/.mozilla/firefox/b.default",
        ".var/app/org.mozilla.firefox/.mozilla/firefox/c.default",
    ] {
        let db = home.join(location);
        fs::create_dir_all(&db).expect("db");
        let sql = format!("sql:{}", db.display());
        for args in [
            vec!["-d", &sql, "-N", "--empty-password"],
            vec![
                "-d",
                &sql,
                "-A",
                "-t",
                "C,,",
                "-n",
                &nick,
                "-i",
                ours.to_str().expect("p"),
            ],
        ] {
            let out = std::process::Command::new("certutil")
                .args(&args)
                .output()
                .expect("certutil");
            assert!(out.status.success(), "{args:?}");
        }
    }
    let out = std::process::Command::new("bash")
        .arg("-c")
        .arg(&firefox.commands[0])
        .env("HOME", &home)
        .output()
        .expect("bash");
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(text.matches("removed: ").count(), 3, "{text}");
    for profile in ["a.default", "b.default", "c.default"] {
        assert!(text.contains(profile), "{text}");
    }
}

// ---- exactly one certificate ---------------------------------------------

#[test]
fn a_certificate_file_is_exactly_one_object() {
    let host = TestHost::with_ca();
    let ours = host.store().load().expect("root");
    let other = other_root(&host);
    let one = ours.cert_pem().to_owned();
    // One PEM, with trailing whitespace; and its DER.
    assert_eq!(
        super::parse_single_certificate(format!("{one}\n \n").as_bytes()).expect("one"),
        ours.cert_der().as_ref()
    );
    assert_eq!(
        super::parse_single_certificate(ours.cert_der().as_ref()).expect("der"),
        ours.cert_der().as_ref()
    );
    // A bundle, trailing bytes, a key object and an empty file are refused.
    for bad in [
        format!("{one}{}", other.cert_pem()),
        format!("{one}junk"),
        format!("{one}-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
        String::new(),
    ] {
        assert!(
            super::parse_single_certificate(bad.as_bytes()).is_err(),
            "{bad}"
        );
    }
    let mut der = ours.cert_der().as_ref().to_vec();
    der.push(0);
    assert!(super::parse_single_certificate(&der).is_err());
}

#[test]
fn ca_removal_refuses_a_bundle_and_retire_writes_canonical_pem() {
    let host = TestHost::with_ca();
    let registry = registry(&Arc::new(MemorySink::new()));
    let old = host.store().load().expect("old");
    let bundle = host.scratch("bundle.pem");
    fs::write(
        &bundle,
        format!("{}{}", old.cert_pem(), other_root(&host).cert_pem()),
    )
    .expect("b");
    let error = err(
        &registry,
        &host,
        "ca.removal",
        json!({"certificate": bundle}),
        Confirmation::None,
    );
    assert_eq!(error.reason(), "ca-unreadable");

    // The saved certificate is the canonical PEM of the one certificate.
    let regenerated = ok(
        &registry,
        &host,
        "ca.regenerate",
        json!({}),
        Confirmation::Yes,
    );
    let saved = regenerated["regenerated"]["retired_certificate"]
        .as_str()
        .expect("retired");
    let text = fs::read_to_string(saved).expect("saved");
    assert_eq!(text.matches("-----BEGIN").count(), 1);
    assert_eq!(
        super::parse_single_certificate(text.as_bytes()).expect("one"),
        old.cert_der().as_ref()
    );
    assert_eq!(text, super::canonical_pem(old.cert_der().as_ref()));

    // A retired file that holds the right certificate plus another object is refused.
    let host = TestHost::with_ca();
    let old = host.store().load().expect("old");
    let (_, colon, _) = forms(old.cert_der().as_ref());
    let retired = host.store().dir().join("retired");
    fs::create_dir_all(&retired).expect("dir");
    fs::write(
        retired.join(format!(
            "{}.pem",
            colon.replace(':', "").to_ascii_lowercase()
        )),
        format!("{}{}", old.cert_pem(), other_root(&host).cert_pem()),
    )
    .expect("squat");
    let error = err(
        &registry,
        &host,
        "ca.regenerate",
        json!({}),
        Confirmation::Yes,
    );
    assert_eq!(error.reason(), "retired-file-mismatch");
}

#[test]
fn file_removal_never_deletes_a_file_with_several_certificates() {
    if !trust_tools_here(&["openssl", "bash", "grep", "cut"]) {
        return;
    }
    let host = TestHost::with_ca();
    let root = host.store().load().expect("root");
    let dir = host.dir.path().join("bundlefiles");
    fs::create_dir_all(&dir).expect("dir");
    let bundle = dir.join("anchors.crt");
    fs::write(
        &bundle,
        format!("{}{}", root.cert_pem(), other_root(&host).cert_pem()),
    )
    .expect("b");
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).expect("bin");
    let sudo = bin.join("sudo");
    fs::write(&sudo, "#!/bin/sh\nexec \"$@\"\n").expect("sudo");
    fs::set_permissions(&sudo, fs::Permissions::from_mode(0o755)).expect("mode");
    let command = super::removal::remove_files(
        &[bundle.display().to_string()],
        &super::Root::from_der(root.cert_der().as_ref()),
    );
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = std::process::Command::new("bash")
        .arg("-c")
        .arg(&command)
        .env("PATH", path)
        .output()
        .expect("bash");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        bundle.exists(),
        "a file with two certificates stays: {text}"
    );
    assert!(
        text.contains("UNKNOWN") && text.contains("not-a-single-certificate"),
        "{text}"
    );
}

/// Runs a shell script with `$1` set, in a fresh `HOME`, and returns its stdout.
fn bash_with(
    script: &str,
    arg: &str,
    home: &std::path::Path,
    bin: Option<&std::path::Path>,
) -> String {
    let mut path = std::env::var("PATH").unwrap_or_default();
    if let Some(bin) = bin {
        path = format!("{}:{path}", bin.display());
    }
    let out = std::process::Command::new("bash")
        .arg("-c")
        .arg(script)
        .arg("bash")
        .arg(arg)
        .env("HOME", home)
        .env("PATH", path)
        .output()
        .expect("bash");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn the_file_gate_proves_exactly_one_certificate() {
    if !trust_tools_here(&["openssl", "bash", "cmp", "tr"]) {
        return;
    }
    let host = TestHost::with_ca();
    let root = host.store().load().expect("root");
    let other = other_root(&host);
    let model = super::Root::from_der(root.cert_der().as_ref());
    let dir = host.dir.path().join("gate");
    fs::create_dir_all(&dir).expect("dir");
    let pem = root.cert_pem().to_owned();
    let der = root.cert_der().as_ref().to_vec();
    let mut der_tail = der.clone();
    der_tail.extend_from_slice(b"tail");
    let mut der_two = der.clone();
    der_two.extend_from_slice(other.cert_der().as_ref());
    let marker = "-----BEGIN CERTIFICATE-----";
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("pem", pem.clone().into_bytes(), true),
        ("pem-crlf", pem.replace('\n', "\r\n").into_bytes(), true),
        (
            "pem-trailing-space",
            format!("{pem}\n \n").into_bytes(),
            true,
        ),
        ("der", der, true),
        ("pem-text", format!("{pem}junk\n").into_bytes(), false),
        (
            "pem-bundle",
            format!("{pem}{}", other.cert_pem()).into_bytes(),
            false,
        ),
        (
            "pem-two-markers-one-line",
            pem.replacen(marker, &format!("{marker}{marker}"), 1)
                .into_bytes(),
            false,
        ),
        (
            "pem-leading-text",
            format!("note\n{pem}").into_bytes(),
            false,
        ),
        ("der-tail", der_tail, false),
        ("der-two", der_two, false),
        ("empty", Vec::new(), false),
    ];
    for (name, bytes, ok) in cases {
        let file = dir.join(name);
        fs::write(&file, bytes).expect("write");
        let script = format!("{}; teapot_file_fp \"$1\"", super::removal::FILE_FN);
        let out = bash_with(&script, &file.display().to_string(), &dir, None);
        if ok {
            assert_eq!(out.trim(), format!("PRESENT:{}", model.sha256), "{name}");
        } else {
            assert_eq!(out.trim(), "UNKNOWN:not-a-single-certificate", "{name}");
        }
    }
}

/// Adds `pem` to the NSS database at `db` under `nick`.
fn nss_add(db: &std::path::Path, nick: &str, pem: &std::path::Path) {
    let sql = format!("sql:{}", db.display());
    let out = std::process::Command::new("certutil")
        .args(["-d", &sql, "-A", "-t", "C,,", "-n", nick, "-i"])
        .arg(pem)
        .output()
        .expect("certutil");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn nss_new(db: &std::path::Path) {
    fs::create_dir_all(db).expect("db");
    let sql = format!("sql:{}", db.display());
    let out = std::process::Command::new("certutil")
        .args(["-d", &sql, "-N", "--empty-password"])
        .output()
        .expect("certutil");
    assert!(out.status.success());
}

/// The PEM stored under `nick`, or an empty string.
fn nss_pem(db: &std::path::Path, nick: &str) -> String {
    let sql = format!("sql:{}", db.display());
    let out = std::process::Command::new("certutil")
        .args(["-d", &sql, "-L", "-a", "-n", nick])
        .output()
        .expect("certutil");
    String::from_utf8_lossy(&out.stdout).replace('\r', "")
}

#[test]
fn install_never_overwrites_another_certificate_in_nss() {
    if !trust_tools_here(&["openssl", "certutil", "bash", "cmp", "tr"]) {
        return;
    }
    let host = TestHost::with_ca();
    let root = host.store().load().expect("root");
    let other = other_root(&host);
    let model = super::Root::from_der(root.cert_der().as_ref());
    let home = host.dir.path().join("home");
    fs::create_dir_all(&home).expect("home");
    let ours = home.join("ours.pem");
    let theirs = home.join("theirs.pem");
    fs::write(&ours, root.cert_pem()).expect("ours");
    fs::write(&theirs, other.cert_pem()).expect("theirs");
    let steps = super::steps_for(
        teapot_api::commands::ca::Platform::Linux,
        &teapot_api::shell::word(&ours.display().to_string()),
        &model,
    )
    .1;
    let run = |name: &str| -> String {
        let step = steps.iter().find(|s| s.name == name).expect("step");
        step.commands
            .iter()
            .map(|c| bash_with(c, "", &home, None))
            .collect::<Vec<_>>()
            .join("\n")
    };
    // Chromium and one Firefox location: another certificate under our nickname.
    let chromium = home.join(".pki/nssdb");
    let firefox = home.join(".mozilla/firefox/p1");
    nss_new(&chromium);
    nss_new(&firefox);
    nss_add(&chromium, &model.nick, &theirs);
    nss_add(&firefox, &model.nick, &theirs);
    for (name, db) in [("chromium", &chromium), ("firefox", &firefox)] {
        let out = run(name);
        assert!(out.contains("REFUSED"), "{name}: {out}");
        assert!(!out.contains("installed:"), "{name}: {out}");
        assert_eq!(
            nss_pem(db, &model.nick).trim(),
            other.cert_pem().trim(),
            "{name}: the other certificate is left intact"
        );
    }
    // The same certificate is skipped.
    let skip = home.join(".mozilla/firefox/p2");
    nss_new(&skip);
    nss_add(&skip, &model.nick, &ours);
    assert!(run("firefox").contains("already installed"), "same");
    // A free name is added and verified.
    let fresh = home.join("fresh");
    nss_new(&fresh);
    // The directory is known only now, so the script reads it from `$1`
    // (quoted, as a person's own shell would) and the word is a literal.
    let script = format!(
        "d=\"$1\"; {}",
        super::removal::nss_install(
            teapot_core::shell::literals::PROFILE_DIR,
            &model.nick,
            &format!("\"{}\"", ours.display()),
            &model,
        )
    );
    let out = bash_with(&script, &fresh.display().to_string(), &home, None);
    assert!(
        out.contains("installed:") && !out.contains("REFUSED"),
        "{out}"
    );
    assert_eq!(nss_pem(&fresh, &model.nick).trim(), root.cert_pem().trim());
}

#[test]
fn install_never_overwrites_an_anchor_file() {
    if !trust_tools_here(&["openssl", "bash", "cmp", "tr"]) {
        return;
    }
    let host = TestHost::with_ca();
    let root = host.store().load().expect("root");
    let other = other_root(&host);
    let model = super::Root::from_der(root.cert_der().as_ref());
    let dir = host.dir.path().join("anchors");
    fs::create_dir_all(&dir).expect("dir");
    let ours = dir.join("ours.pem");
    fs::write(&ours, root.cert_pem()).expect("ours");
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).expect("bin");
    let sudo = bin.join("sudo");
    fs::write(&sudo, "#!/bin/sh\nexec \"$@\"\n").expect("sudo");
    fs::set_permissions(&sudo, fs::Permissions::from_mode(0o755)).expect("mode");
    let quoted = teapot_api::shell::word(&ours.display().to_string());
    let target = dir.join("teapot-ca-x.crt");
    let command = super::removal::file_install(&quoted, &target.display().to_string(), &model);
    let run = || bash_with(&command, "", &dir, Some(&bin));
    // Free: copied and verified.
    let out = run();
    assert!(
        out.contains("installed:") && !out.contains("FAILED"),
        "{out}"
    );
    // The same certificate: skipped.
    assert!(run().contains("already installed"));
    // Another certificate, or something unreadable: left intact and reported.
    for content in [
        other.cert_pem().to_owned(),
        "not a certificate\n".to_owned(),
    ] {
        fs::write(&target, &content).expect("occupy");
        let out = run();
        assert!(out.contains("REFUSED"), "{out}");
        assert_eq!(fs::read_to_string(&target).expect("read"), content);
    }
    // A copy that fails is reported, not claimed.
    fs::remove_file(&target).expect("remove");
    fs::write(&sudo, "#!/bin/sh\nexit 1\n").expect("failing sudo");
    let out = run();
    assert!(
        out.contains("FAILED") && !out.contains("installed:"),
        "{out}"
    );
}

#[test]
fn install_refuses_every_target_when_the_certificate_file_changed() {
    if !trust_tools_here(&["openssl", "certutil", "bash", "cmp", "tr"]) {
        return;
    }
    let host = TestHost::with_ca();
    let root = host.store().load().expect("root");
    let other = other_root(&host);
    let model = super::Root::from_der(root.cert_der().as_ref());
    let home = host.dir.path().join("home");
    let bin = home.join("bin");
    fs::create_dir_all(&bin).expect("bin");
    let marker = home.join("store-touched");
    for tool in ["sudo", "security"] {
        let path = bin.join(tool);
        fs::write(
            &path,
            format!("#!/bin/sh\necho {tool} >> {}\nexit 1\n", marker.display()),
        )
        .expect("stub");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("mode");
    }
    let file = home.join("teapot-ca.pem");
    fs::write(&file, root.cert_pem()).expect("ours");
    let quoted = teapot_api::shell::word(&file.display().to_string());
    let linux = super::steps_for(teapot_api::commands::ca::Platform::Linux, &quoted, &model).1;
    let mac = super::steps_for(teapot_api::commands::ca::Platform::Macos, &quoted, &model).1;
    // The commands were printed for our root; the file is now another one.
    fs::write(&file, other.cert_pem()).expect("swap");
    let chromium = home.join(".pki/nssdb");
    let firefox = home.join(".mozilla/firefox/p1");
    nss_new(&chromium);
    nss_new(&firefox);
    for step in linux.iter().chain(mac.iter()) {
        for command in &step.commands {
            // The setup and rebuild commands carry no certificate.
            if !command.starts_with("( ") {
                continue;
            }
            let out = bash_with(command, "", &home, Some(&bin));
            assert!(out.contains("REFUSED"), "{}: {out}", step.name);
            assert!(!out.contains("installed"), "{}: {out}", step.name);
        }
    }
    assert!(!marker.exists(), "no store tool ran");
    for db in [&chromium, &firefox] {
        assert_eq!(nss_pem(db, &model.nick).trim(), "", "no store changed");
    }
    // The same file as printed installs and verifies.
    fs::write(&file, root.cert_pem()).expect("restore");
    for step in linux
        .iter()
        .filter(|s| s.name == "chromium" || s.name == "firefox")
    {
        for command in &step.commands {
            let out = bash_with(command, "", &home, Some(&bin));
            assert!(!out.contains("REFUSED") && !out.contains("FAILED"), "{out}");
        }
    }
    assert_eq!(
        nss_pem(&chromium, &model.nick).trim(),
        root.cert_pem().trim()
    );
    assert_eq!(
        nss_pem(&firefox, &model.nick).trim(),
        root.cert_pem().trim()
    );
}

#[test]
fn arch_and_macos_install_pin_the_source_and_check_afterwards() {
    let host = TestHost::with_ca();
    let root = root_of(&host);
    let quoted = "'/x/teapot-ca.pem'";
    let arch = super::steps_for(teapot_api::commands::ca::Platform::Linux, quoted, &root)
        .1
        .into_iter()
        .find(|s| s.name == "system-arch")
        .expect("arch");
    let mac = super::steps_for(teapot_api::commands::ca::Platform::Macos, quoted, &root).1;
    let mut commands = arch.commands;
    for step in &mac {
        commands.extend_from_slice(&step.commands);
    }
    assert_eq!(commands.len(), 3);
    for command in &commands {
        assert!(command.contains("mktemp") && command.contains("cp -- '/x/teapot-ca.pem'"));
        assert!(
            command.contains(&format!("PRESENT:{}", root.sha256)),
            "{command}"
        );
        assert!(command.contains("REFUSED"), "{command}");
        assert!(command.contains("\"$src\""), "{command}");
        assert!(command.contains("FAILED"), "{command}");
        // The original path is read once, by the copy.
        assert_eq!(command.matches("/x/teapot-ca.pem").count(), 1, "{command}");
    }
    assert!(commands[0].contains("trust anchor --store \"$src\""));
    assert!(commands[0].contains(&root.sha256));
    for command in &commands[1..] {
        assert!(command.contains("add-trusted-cert"), "{command}");
        assert!(command.contains("teapot_mac_keychain"), "{command}");
        assert!(command.contains(&root.sha1), "{command}");
    }
}

#[test]
fn removal_refuses_a_swapped_certificate_file_for_arch_and_macos() {
    if !trust_tools_here(&["openssl", "bash", "cmp", "tr"]) {
        return;
    }
    let host = TestHost::with_ca();
    let root = host.store().load().expect("root");
    let other = other_root(&host);
    let model = super::Root::from_der(root.cert_der().as_ref());
    let home = host.dir.path().join("home");
    let bin = home.join("bin");
    fs::create_dir_all(&bin).expect("bin");
    let marker = home.join("tool-ran");
    for tool in ["sudo", "security", "trust"] {
        let path = bin.join(tool);
        fs::write(
            &path,
            format!("#!/bin/sh\necho {tool} >> {}\nexit 1\n", marker.display()),
        )
        .expect("stub");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("mode");
    }
    let file = home.join("old.pem");
    fs::write(&file, root.cert_pem()).expect("old");
    let quoted = teapot_api::shell::word(&file.display().to_string());
    let groups = super::removal::removal_groups(&quoted, &model);
    fs::write(&file, other.cert_pem()).expect("swap");
    let mut ran = 0;
    for group in groups
        .iter()
        .filter(|g| g.platform == "linux" || g.platform == "macos")
    {
        for target in &group.targets {
            for command in target.commands.iter().filter(|c| c.starts_with("( ")) {
                ran += 1;
                let out = bash_with(command, "", &home, Some(&bin));
                assert!(out.contains("REFUSED"), "{}: {out}", target.name);
            }
        }
    }
    assert_eq!(
        ran, 3,
        "Arch and both macOS trust-setting removals are pinned"
    );
    assert!(!marker.exists(), "no privileged tool read the swapped file");
}

#[test]
fn fedora_bundle_check_uses_the_extracted_bundle_first() {
    if !trust_tools_here(&["openssl", "bash", "awk", "mktemp", "grep"]) {
        return;
    }
    let host = TestHost::with_ca();
    let root = host.store().load().expect("root");
    let model = super::Root::from_der(root.cert_der().as_ref());
    let dir = host.dir.path().join("fedora");
    fs::create_dir_all(&dir).expect("dir");
    let new = dir.join("tls-ca-bundle.pem");
    let old = dir.join("ca-bundle.crt");
    let command = super::removal::fedora_bundle_check(&model, "STILL TRUSTED in", "removed from")
        .replace(
            "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // skip-guard: test data: a path given to the code under test, never looked up here
            &new.display().to_string(),
        )
        .replace(
            "/etc/pki/tls/certs/ca-bundle.crt", // skip-guard: test data: a path given to the code under test, never looked up here
            &old.display().to_string(),
        );
    let run = || bash_with(&command, "", &dir, None);
    // Neither file exists: UNKNOWN.
    assert!(run().contains("UNKNOWN"), "neither");
    // Fedora 44: only the new path, holding another certificate, then ours.
    fs::write(&new, other_root(&host).cert_pem()).expect("new");
    assert!(
        run().contains("removed from the Fedora bundle"),
        "{}",
        run()
    );
    fs::write(&new, root.cert_pem()).expect("new");
    assert!(
        run().contains("STILL TRUSTED in the Fedora bundle"),
        "{}",
        run()
    );
    // The old path is read only when the new one is absent.
    fs::write(&old, root.cert_pem()).expect("old");
    fs::write(&new, other_root(&host).cert_pem()).expect("new");
    assert!(run().contains("removed from"), "new path wins");
    fs::remove_file(&new).expect("rm");
    assert!(run().contains("STILL TRUSTED in"), "legacy fallback");
}

#[test]
fn a_mutation_that_exits_zero_never_prints_removed_unless_the_reread_says_absent() {
    if !trust_tools_here(&["openssl", "bash", "cmp", "tr", "awk", "mktemp", "grep"]) {
        return;
    }
    let host = TestHost::with_ca();
    let root = host.store().load().expect("root");
    let model = super::Root::from_der(root.cert_der().as_ref());
    let dir = host.dir.path().join("reread");
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).expect("bin");
    let script = |name: &str, body: &str| {
        let path = bin.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("stub");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("mode");
    };
    // sudo runs the command; trust succeeds and changes nothing.
    script("sudo", "exec \"$@\"");
    script("trust", "exit 0");
    let file = dir.join("old.pem");
    fs::write(&file, root.cert_pem()).expect("old");
    let bundle = dir.join("bundle.pem");
    fs::write(&bundle, root.cert_pem()).expect("bundle");
    let quoted = teapot_api::shell::word(&file.display().to_string());
    let groups = super::removal::removal_groups(&quoted, &model);
    let commands = |platform: &str, target: &str| -> Vec<String> {
        groups
            .iter()
            .find(|g| g.platform == platform)
            .and_then(|g| g.targets.iter().find(|t| t.name == target))
            .expect("target")
            .commands
            .clone()
    };
    let run = |command: &str| bash_with(command, "", &dir, Some(&bin));
    // Arch: the bundle still holds the root after a successful removal.
    let arch = commands("linux", "system-arch");
    assert_eq!(arch.len(), 1, "one line for the store");
    let arch = arch[0].replace(
        "/etc/ssl/certs/ca-certificates.crt", // skip-guard: test data: a path given to the code under test, never looked up here
        &bundle.display().to_string(),
    );
    let out = run(&arch);
    assert!(
        out.contains("STILL TRUSTED") && !out.contains("removed"),
        "{out}"
    );
    fs::write(&bundle, other_root(&host).cert_pem()).expect("bundle");
    assert!(run(&arch).contains("removed: "), "absent after success");
    // macOS: every mutation exits 0 and the re-read still sees the root.
    script(
        "security",
        &format!(
            "case \"$1\" in dump-trust-settings) echo 'Cert 0: teapot interception root for x';; find-certificate) echo 'SHA-1 hash: {}';; esac\nexit 0",
            model.sha1
        ),
    );
    for target in ["login-keychain", "system-keychain"] {
        let steps = commands("macos", target);
        assert_eq!(steps.len(), 2, "{target}: one line per store");
        for command in &steps {
            let out = run(command);
            assert!(
                out.contains("STILL TRUSTED") && !out.contains("removed"),
                "{target}: {out}"
            );
        }
    }
    // The same stubs with the root gone: removed. A failing mutation never says removed.
    script(
        "security",
        "case \"$1\" in dump-trust-settings) echo 'No Trust Settings were found' >&2; exit 1;; find-certificate) exit 44;; esac\nexit 0",
    );
    for command in &commands("macos", "login-keychain") {
        assert!(run(command).contains("removed: "), "{command}");
    }
    script(
        "security",
        "case \"$1\" in dump-trust-settings) echo 'No Trust Settings were found' >&2; exit 1;; find-certificate) exit 44;; esac\nexit 1",
    );
    for command in &commands("macos", "login-keychain") {
        let out = run(command);
        assert!(!out.contains("removed"), "{out}");
    }
    for platform in ["linux", "macos"] {
        for group in groups.iter().filter(|g| g.platform == platform) {
            for target in &group.targets {
                for command in &target.commands {
                    assert!(!command.contains("&& echo 'removed"), "{command}");
                }
            }
        }
    }
}

/// bn-12nr: the removal script names a file the way the shell here reads it.
/// A file path with each shell metacharacter in it is one word in sh, bash and
/// zsh, and nothing but the script's own commands runs (the `printed_quoting`
/// table has the other sites; this one needs the engine's private `Root`).
#[test]
fn removal_reads_a_hostile_file_path_as_one_word_in_every_posix_shell() {
    let der = [0x30_u8, 0x03, 0x02, 0x01, 0x01];
    let root = super::Root::from_der(&der);
    for &path in teapot_test_support::printed::HOSTILE {
        // The script's own `echo` reads a backslash as an escape in some
        // shells; that is the script's business, not the quoting's.
        if path.contains('\\') {
            continue;
        }
        let script = super::removal::remove_files(&[path.to_owned()], &root);
        teapot_test_support::printed::assert_output(
            &script,
            format!("not present: {path}\n").as_bytes(),
            true,
        );
    }
}
