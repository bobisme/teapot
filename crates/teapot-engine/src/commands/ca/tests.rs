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

use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{ServerName, UnixTime};
use serde_json::{Value, json};
use teapot_api::commands::ca::{CaExport, CaInstall, CaRegenerate, CaShow};
use teapot_api::registry::{
    AuditLog, Client, ClientKind, Confirmation, Envelope, Exit, MemorySink, NoItems, Registry,
    Request,
};
use time::OffsetDateTime;
use time::macros::datetime;

use super::CaHost;
use crate::ca::authority::{CaStore, CaSubject, CertificateAuthority};
use crate::ca::mint::{LeafName, RingKeys};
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
}

impl TestHost {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
            adopted: AtomicUsize::new(0),
            engine: false,
            last_adopted: Mutex::new(None),
        }
    }

    fn store(&self) -> CaStore {
        CaStore::under_data_dir(&self.dir.path().join("data"))
    }

    /// A CA as the engine would have created at first start.
    fn with_ca() -> Self {
        let host = Self::new();
        host.store()
            .load_or_create(&host.subject(), &RingKeys::ecdsa_p256(), &OsRandom, NOW)
            .expect("create");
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
        Arc::new(FixedClock(NOW))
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
    for name in ["ca.show", "ca.export", "ca.install", "ca.regenerate"] {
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
fn install_quotes_a_hostile_path() {
    assert_eq!(super::shell_quote("/a b/it's"), r"'/a b/it'\''s'");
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
    let provider = Arc::new(rustls::crypto::ring::default_provider());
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
