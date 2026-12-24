//! Tests of the CA, the minter and the cache. Plain unit tests: no lab runtime
//! is needed (handshakes run in memory), and the clock is a local fixed clock.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex, OnceLock, PoisonError};
use std::time::Duration as StdDuration;

use proptest::prelude::*;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::server::ResolvesServerCert;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use teapot_core::dirs::Env;
use teapot_core::names::canonical::NameError;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use x509_parser::extensions::GeneralName;

use super::authority::{CaError, CaStore, CaSubject, CertificateAuthority, InvalidCa};
use super::cache::REFRESH_MARGIN;
use super::key_type::KeyType;
use super::mint::{KeySource, LEAF_BACKDATE, LEAF_VALIDITY, LeafName, MintError, RingKeys};
use super::old_root;
use super::resolver::{Minter, MinterParts};
use super::serial::{OsRandom, RandomError, Randomness, SERIAL_LEN};
use crate::clock::{Clock, ClockTimeProvider, SharedClock};

const START: OffsetDateTime = datetime!(2030-03-04 05:06:07 UTC);

/// A clock a test sets by hand.
#[derive(Debug)]
struct TestClock(Mutex<OffsetDateTime>);

impl TestClock {
    fn new(now: OffsetDateTime) -> Arc<Self> {
        Arc::new(Self(Mutex::new(now)))
    }

    fn set(&self, now: OffsetDateTime) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = now;
    }

    fn advance(&self, by: Duration) {
        let now = self.now_utc();
        self.set(now + by);
    }
}

impl Clock for TestClock {
    fn now_utc(&self) -> OffsetDateTime {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn monotonic(&self) -> StdDuration {
        StdDuration::ZERO
    }
}

/// Repeatable "random" bytes: a counter run through a mixing function.
#[derive(Debug)]
struct SeededRandom(AtomicU64);

impl SeededRandom {
    fn new(seed: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(seed)))
    }
}

impl Randomness for SeededRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RandomError> {
        for chunk in buf.chunks_mut(8) {
            let mut x = self.0.fetch_add(1, Ordering::Relaxed);
            // splitmix64
            x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
            x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            x ^= x >> 31;
            chunk.copy_from_slice(&x.to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    teapot_tls::provider()
}

fn subject() -> CaSubject {
    CaSubject::new("bob@testhost")
}

fn root(keys: &dyn KeySource, rng: &dyn Randomness, now: OffsetDateTime) -> CertificateAuthority {
    CertificateAuthority::generate(&subject(), keys, rng, now).expect("root")
}

fn minter_with(
    ca: CertificateAuthority,
    clock: SharedClock,
    keys: RingKeys,
    rng: Arc<dyn Randomness>,
    capacity: usize,
) -> Arc<Minter> {
    let parts = MinterParts {
        keys: keys.shared(),
        rng,
        clock,
        provider: provider(),
        capacity: std::num::NonZeroUsize::new(capacity).expect("capacity"),
    };
    Arc::new(Minter::new(Arc::new(ca), parts))
}

/// A minter with production's root and leaf keys, at `START`, with OS
/// randomness.
fn production_minter(capacity: usize) -> (Arc<Minter>, Arc<TestClock>) {
    let clock = TestClock::new(START);
    let ca = root(&RingKeys::production_root(), &OsRandom, START);
    let leaves = RingKeys::production_leaf();
    let minter = minter_with(ca, clock.clone(), leaves, OsRandom::shared(), capacity);
    (minter, clock)
}

fn dns(name: &str) -> LeafName {
    LeafName::from_server_name(name.as_bytes()).expect("name")
}

fn ip(addr: IpAddr) -> LeafName {
    LeafName::Ip(addr)
}

fn parse(der: &[u8]) -> x509_parser::certificate::X509Certificate<'_> {
    let (rest, cert) = x509_parser::parse_x509_certificate(der).expect("parse");
    assert_eq!(rest, &[] as &[u8]);
    cert
}

fn time_of(t: x509_parser::time::ASN1Time) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(t.timestamp()).expect("time")
}

/// A client that trusts only `root`, taking its time from `clock`.
fn client_trusting(root: &CertificateDer<'static>, clock: &SharedClock) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).expect("root");
    let time = ClockTimeProvider::new(clock.clone()).into_provider();
    Arc::new(
        ClientConfig::builder_with_details(provider(), time)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// The per-connection server config, as bn-3cn builds it.
fn server_for(minter: &Arc<Minter>, fallback: Option<LeafName>) -> Arc<ServerConfig> {
    let mut config = minter.base_server_config().expect("base");
    config.cert_resolver = minter.resolver(fallback);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// A full TLS handshake in memory.
fn handshake(
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    name: ServerName<'static>,
) -> Result<(), rustls::Error> {
    connect(client, server, name).map(|_| ())
}

/// As [`handshake`], and both ends of the connection.
fn connect(
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    name: ServerName<'static>,
) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
    let mut c = ClientConnection::new(client, name)?;
    let mut s = ServerConnection::new(server)?;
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
            return Ok((c, s));
        }
    }
    Err(rustls::Error::General(
        "handshake did not finish".to_owned(),
    ))
}

fn server_name(name: &str) -> ServerName<'static> {
    ServerName::try_from(name.to_owned()).expect("server name")
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path)
        .expect("meta")
        .permissions()
        .mode()
        & 0o7777
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

// --- The CA on disk -------------------------------------------------------

#[test]
fn the_default_location_is_the_data_directory() {
    let env = Env::new().with("HOME", "/home/u"); // skip-guard: test data: a path given to the code under test, never looked up here
    let store = CaStore::default_location(&env).expect("store");
    // skip-guard: test data: a path given to the code under test, never looked up here
    assert_eq!(store.dir(), Path::new("/home/u/.local/share/teapot/ca"));
    assert_eq!(
        store.key_path(),
        Path::new("/home/u/.local/share/teapot/ca/teapot-ca.key") // skip-guard: test data: a path given to the code under test, never looked up here
    );
    let env = env.with("XDG_DATA_HOME", "/xdg");
    let store = CaStore::default_location(&env).expect("store");
    assert_eq!(store.dir(), Path::new("/xdg/teapot/ca"));
}

#[test]
fn first_use_creates_a_private_directory_and_key() {
    let tmp = tempfile::tempdir().expect("tmp");
    let data = tmp.path().join("share").join("teapot");
    let store = CaStore::under_data_dir(&data);
    let keys = RingKeys::production_root();
    let (ca, created) = store
        .load_or_create(&subject(), &keys, &OsRandom, START)
        .expect("create");
    assert!(created);
    assert_eq!(store.dir(), data.join("ca"));
    assert_eq!(mode(store.dir()), 0o700);
    assert_eq!(mode(&data), 0o700, "missing parents are created 0700 too");
    assert_eq!(mode(&store.key_path()), 0o600);
    assert_eq!(mode(&store.cert_path()) & 0o600, 0o600);
    // Nothing but the two files: no temporary left behind.
    let mut names: Vec<_> = fs::read_dir(store.dir())
        .expect("ls")
        .map(|e| e.expect("entry").file_name().into_string().expect("utf8"))
        .collect();
    names.sort();
    assert_eq!(names, ["teapot-ca.key", "teapot-ca.pem"]);
    // The key file is a PKCS #8 key; the certificate file holds no key.
    let key = fs::read_to_string(store.key_path()).expect("key");
    assert!(key.starts_with("-----BEGIN PRIVATE KEY-----"));
    let cert = fs::read_to_string(store.cert_path()).expect("cert");
    assert!(!cert.contains("PRIVATE KEY"));

    // Second use loads the same root.
    let (again, created) = store
        .load_or_create(&subject(), &keys, &OsRandom, START + Duration::days(9))
        .expect("load");
    assert!(!created);
    assert_eq!(again.cert_der(), ca.cert_der());
    assert_eq!(again.not_after(), ca.not_after());
    assert_eq!(again.spki_der(), ca.spki_der());
}

#[test]
fn a_loaded_root_signs_leaves_its_certificate_verifies() {
    let tmp = tempfile::tempdir().expect("tmp");
    let store = CaStore::at(tmp.path().join("ca"));
    let written = store
        .regenerate(&subject(), &RingKeys::production_root(), &OsRandom, START)
        .expect("write");
    let loaded = store.load().expect("load");
    let clock = TestClock::new(START);
    let shared: SharedClock = clock;
    let leaves = RingKeys::production_leaf();
    let minter = minter_with(loaded, shared.clone(), leaves, OsRandom::shared(), 8);
    let client = client_trusting(written.cert_der(), &shared);
    handshake(
        client,
        server_for(&minter, None),
        server_name("example.test"),
    )
    .expect("a leaf from the reloaded root verifies against the stored root");
}

fn created_store() -> (tempfile::TempDir, CaStore) {
    let tmp = tempfile::tempdir().expect("tmp");
    let store = CaStore::at(tmp.path().join("ca"));
    store
        .regenerate(&subject(), &RingKeys::production_root(), &OsRandom, START)
        .expect("create");
    (tmp, store)
}

#[test]
fn a_key_others_can_access_is_refused_with_the_fix() {
    for bad in [0o640, 0o604, 0o620, 0o602, 0o660, 0o644, 0o666] {
        let (_tmp, store) = created_store();
        set_mode(&store.key_path(), bad);
        let err = store.load().expect_err("refused");
        assert!(
            matches!(err, CaError::KeyTooOpen { mode, .. } if mode == bad),
            "{bad:o}: {err:?}"
        );
        let text = err.to_string();
        assert!(text.contains("chmod 600"), "{text}");
        assert!(text.contains(&store.key_path().display().to_string()));
        // load_or_create must refuse too, not replace the key.
        let again =
            store.load_or_create(&subject(), &RingKeys::production_root(), &OsRandom, START);
        assert!(matches!(again, Err(CaError::KeyTooOpen { .. })));
    }
    // Owner-only modes are fine.
    for good in [0o600, 0o400] {
        let (_tmp, store) = created_store();
        set_mode(&store.key_path(), good);
        store.load().expect("owner-only key loads");
    }
}

#[test]
fn files_owned_by_another_user_are_refused() {
    use std::os::unix::fs::MetadataExt as _;
    let (_tmp, store) = created_store();
    let me = fs::metadata(store.dir()).expect("meta").uid();
    store.clone().with_owner(me).load().expect("own files load");
    // Seen from another uid, everything we own is foreign; the directory is
    // checked first.
    let foreign = store.clone().with_owner(me.wrapping_add(1));
    let err = foreign.load().expect_err("refused");
    assert!(
        matches!(&err, CaError::NotOwned { path, uid, .. } if path == store.dir() && *uid == me),
        "{err:?}"
    );
    let text = err.to_string();
    assert!(
        text.contains("teapot ca regenerate") && text.contains("chown"),
        "{text}"
    );
    let again = foreign.load_or_create(&subject(), &RingKeys::production_root(), &OsRandom, START);
    assert!(matches!(again, Err(CaError::NotOwned { .. })));
    assert!(matches!(
        foreign.regenerate(&subject(), &RingKeys::production_root(), &OsRandom, START),
        Err(CaError::NotOwned { .. })
    ));
}

#[test]
fn a_key_or_certificate_owned_by_another_user_is_refused() {
    use std::os::unix::fs::MetadataExt as _;
    // The directory check comes first, so the per-file check is reached
    // directly: each file must belong to the expected owner too.
    let (_tmp, store) = created_store();
    let me = fs::metadata(store.key_path()).expect("meta").uid();
    let err = super::authority::read_ca_file_for_test(&store.key_path(), me.wrapping_add(1))
        .expect_err("refused");
    assert!(
        matches!(&err, CaError::NotOwned { path, .. } if *path == store.key_path()),
        "{err:?}"
    );
    let err = super::authority::read_ca_file_for_test(&store.cert_path(), me.wrapping_add(1))
        .expect_err("refused");
    assert!(
        matches!(&err, CaError::NotOwned { path, .. } if *path == store.cert_path()),
        "{err:?}"
    );
}

#[test]
fn a_directory_others_can_enter_is_refused() {
    let (_tmp, store) = created_store();
    set_mode(store.dir(), 0o750);
    let err = store.load().expect_err("refused");
    assert!(
        matches!(err, CaError::DirTooOpen { mode: 0o750, .. }),
        "{err:?}"
    );
    assert!(err.to_string().contains("chmod 700"));
}

#[test]
fn symbolic_links_are_refused() {
    // The key is a link to a perfectly private key elsewhere.
    let (tmp, store) = created_store();
    let elsewhere = tmp.path().join("elsewhere.key");
    fs::rename(store.key_path(), &elsewhere).expect("move");
    std::os::unix::fs::symlink(&elsewhere, store.key_path()).expect("link");
    let err = store.load().expect_err("refused");
    assert!(matches!(err, CaError::Symlink { .. }), "{err:?}");

    // The CA directory itself is a link.
    let (tmp, store) = created_store();
    let real = tmp.path().join("real-ca");
    fs::rename(store.dir(), &real).expect("move");
    std::os::unix::fs::symlink(&real, store.dir()).expect("link");
    let err = store.load().expect_err("refused");
    assert!(matches!(err, CaError::Symlink { .. }), "{err:?}");
}

#[test]
fn broken_pairs_are_refused_not_replaced() {
    // Only a key.
    let (_tmp, store) = created_store();
    fs::remove_file(store.cert_path()).expect("rm");
    let err = store
        .load_or_create(&subject(), &RingKeys::production_root(), &OsRandom, START)
        .expect_err("incomplete");
    assert!(matches!(err, CaError::Incomplete { .. }), "{err:?}");
    assert!(store.key_path().exists(), "the key is not overwritten");

    // A key from another root.
    let (_tmp, store) = created_store();
    let (_tmp2, other) = created_store();
    fs::copy(other.cert_path(), store.cert_path()).expect("cp");
    let err = store.load().expect_err("mismatch");
    assert!(
        matches!(
            err,
            CaError::Invalid {
                kind: InvalidCa::Mismatch,
                ..
            }
        ),
        "{err:?}"
    );

    // Not a key at all.
    let (_tmp, store) = created_store();
    fs::write(store.key_path(), "not a key").expect("write");
    let err = store.load().expect_err("garbage");
    assert!(
        matches!(
            err,
            CaError::Invalid {
                kind: InvalidCa::Key,
                ..
            }
        ),
        "{err:?}"
    );

    // A certificate that is not a CA: a leaf.
    let (_tmp, store) = created_store();
    let ca = store.load().expect("load");
    let clock: SharedClock = TestClock::new(START);
    let minter = minter_with(
        ca,
        clock,
        RingKeys::production_leaf(),
        OsRandom::shared(),
        4,
    );
    let leaf = minter.leaf(&dns("leaf.test")).expect("leaf");
    let leaf_pem = pem(leaf.leaf_der());
    fs::write(store.cert_path(), leaf_pem).expect("write");
    let err = store.load().expect_err("not a CA");
    assert!(
        matches!(
            err,
            CaError::Invalid {
                kind: InvalidCa::NotCa,
                ..
            }
        ),
        "{err:?}"
    );

    // Too large to read.
    let (_tmp, store) = created_store();
    fs::write(store.cert_path(), vec![b'A'; 70 * 1024]).expect("write");
    let err = store.load().expect_err("large");
    assert!(matches!(err, CaError::TooLarge { .. }), "{err:?}");
}

fn pem(der: &CertificateDer<'_>) -> String {
    use base64::Engine as _;
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(der.as_ref())
    )
}

#[test]
fn regenerate_replaces_the_root_and_keeps_the_modes() {
    let (_tmp, store) = created_store();
    let old = store.load().expect("old");
    let new = store
        .regenerate(&subject(), &RingKeys::production_root(), &OsRandom, START)
        .expect("regenerate");
    assert_ne!(old.cert_der(), new.cert_der());
    assert_ne!(old.spki_der(), new.spki_der());
    assert_eq!(store.load().expect("load").cert_der(), new.cert_der());
    assert_eq!(mode(&store.key_path()), 0o600);
    assert_eq!(mode(store.dir()), 0o700);
}

#[test]
fn nothing_prints_key_material() {
    let (_tmp, store) = created_store();
    let ca = store.load().expect("load");
    let key_pem = fs::read_to_string(store.key_path()).expect("key");
    let key_body: String = key_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let clock: SharedClock = TestClock::new(START);
    let minter = minter_with(
        ca,
        clock,
        RingKeys::production_leaf(),
        OsRandom::shared(),
        4,
    );
    let leaf = minter.leaf(&dns("debug.test")).expect("leaf");
    let secret = minter.authority().private_key_pem();
    assert_eq!(secret.expose(), key_pem, "export gives the stored key");
    let printed = [
        format!("{:?}", minter.authority()),
        format!("{minter:?}"),
        format!("{leaf:?}"),
        format!("{secret:?}"),
        format!("{:?}", minter.resolver(None)),
        format!("{:?}", store.load().map(|_| ())),
    ];
    for text in printed {
        assert!(!text.contains("PRIVATE KEY"), "{text}");
        assert!(!text.contains(&key_body[..40]), "{text}");
    }
}

// --- The root's key -------------------------------------------------------

/// The signature algorithm in `cert`, dotted.
fn signed_with(cert: &CertificateDer<'_>) -> String {
    parse(cert).signature_algorithm.algorithm.to_id_string()
}

const ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
const ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";

/// A handshake at each TLS version with a client that trusts only `root`.
fn serves(minter: &Arc<Minter>, root: &CertificateDer<'static>, clock: &SharedClock) {
    for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
        let mut roots = RootCertStore::empty();
        roots.add(root.clone()).expect("root");
        let time = ClockTimeProvider::new(clock.clone()).into_provider();
        let client = ClientConfig::builder_with_details(provider(), time)
            .with_protocol_versions(&[version])
            .expect("version")
            .with_root_certificates(roots)
            .with_no_client_auth();
        handshake(
            Arc::new(client),
            server_for(minter, None),
            server_name("site.test"),
        )
        .unwrap_or_else(|e| panic!("{:?}: {e}", version.version));
    }
}

#[test]
fn a_new_root_is_p384_and_signs_p256_leaves_with_sha384() {
    let tmp = tempfile::tempdir().expect("tmp");
    let store = CaStore::at(tmp.path().join("ca"));
    let (made, created) = store
        .load_or_create(&subject(), &RingKeys::production_root(), &OsRandom, START)
        .expect("create");
    assert!(created);
    // As made and as loaded again: the key file must be one that loads.
    for ca in [made, store.load().expect("load")] {
        assert!(
            ca.issuer().key().signs_with_provider(),
            "ring needs about five times as long for a P-384 signature"
        );
        assert_eq!(ca.key_type(), KeyType::EcdsaP384);
        assert_eq!(signed_with(ca.cert_der()), ECDSA_WITH_SHA384);
        let root = ca.cert_der().clone();
        let clock: SharedClock = TestClock::new(START);
        let minter = Arc::new(Minter::new(
            Arc::new(ca),
            MinterParts::production(clock.clone()),
        ));
        let leaf = minter.leaf(&dns("site.test")).expect("leaf");
        assert_eq!(KeyType::of(&parse(leaf.leaf_der())), KeyType::EcdsaP256);
        assert_eq!(signed_with(leaf.leaf_der()), ECDSA_WITH_SHA384);
        serves(&minter, &root, &clock);
    }
}

#[test]
fn a_p256_root_from_before_is_used_as_it_is_and_its_files_are_not_touched() {
    let tmp = tempfile::tempdir().expect("tmp");
    let store = CaStore::at(tmp.path().join("ca"));
    old_root::install(&store);
    let before = old_root::files(store.dir());

    // What an engine start does today.
    let (ca, created) = store
        .load_or_create(
            &subject(),
            &RingKeys::production_root(),
            &OsRandom,
            old_root::MADE,
        )
        .expect("the old root loads");
    assert!(!created);
    assert_eq!(ca.key_type(), KeyType::EcdsaP256);
    assert_eq!(ca.cert_pem(), old_root::CERT_PEM);
    assert_eq!(ca.private_key_pem().expose(), old_root::KEY_PEM);

    let root = ca.cert_der().clone();
    assert_eq!(pem_text(&root), old_root::CERT_PEM);
    let clock: SharedClock = TestClock::new(old_root::MADE);
    let minter = Arc::new(Minter::new(
        Arc::new(ca),
        MinterParts::production(clock.clone()),
    ));
    let leaf = minter.leaf(&dns("site.test")).expect("leaf");
    assert_eq!(KeyType::of(&parse(leaf.leaf_der())), KeyType::EcdsaP256);
    assert_eq!(signed_with(leaf.leaf_der()), ECDSA_WITH_SHA256);
    serves(&minter, &root, &clock);

    assert_eq!(old_root::files(store.dir()), before);
}

/// `der` as teapot writes a certificate file.
fn pem_text(der: &CertificateDer<'_>) -> String {
    use base64::Engine as _;
    let body = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("ASCII"))
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

#[test]
fn every_key_type_has_its_name() {
    use teapot_test_support::tls_signatures as signed;
    for (root, name, shown) in [
        (signed::P256_SHA512.root, "ecdsa-p256", "ECDSA P-256"),
        (signed::P384_SHA512.root, "ecdsa-p384", "ECDSA P-384"),
        (signed::P521_SHA512.root, "ecdsa-p521", "ECDSA P-521"),
        (signed::RSA2048_SHA256.root, "rsa-2048", "RSA 2048"),
        (signed::RSA1024_CA.root, "rsa-1024", "RSA 1024"),
        (
            signed::ML_DSA_65.root,
            "other",
            "of a type teapot does not know",
        ),
    ] {
        let key = KeyType::of(&parse(root));
        assert_eq!(
            (key.name().as_str(), key.to_string().as_str()),
            (name, shown)
        );
    }
    let lab = root(&RingKeys::ed25519(), &OsRandom, START);
    assert_eq!(lab.key_type().name(), "ed25519");
}

// --- The root's profile ---------------------------------------------------

#[test]
fn the_root_is_constrained_and_names_itself() {
    let now = datetime!(2030-03-04 05:06:07.891 UTC);
    let ca = root(&RingKeys::production_root(), &OsRandom, now);
    let cert = parse(ca.cert_der());
    let bc = cert.basic_constraints().expect("bc").expect("present");
    assert!(bc.critical);
    assert!(bc.value.ca);
    assert_eq!(bc.value.path_len_constraint, Some(0));
    let ku = cert.key_usage().expect("ku").expect("present").value;
    assert!(ku.key_cert_sign() && ku.crl_sign());
    assert!(!ku.digital_signature() && !ku.key_encipherment());
    assert!(cert.extended_key_usage().expect("eku").is_none());
    let subject = cert.subject().to_string();
    assert!(
        subject.contains("CN=teapot interception root for bob@testhost"),
        "{subject}"
    );
    assert!(
        subject.contains("O=teapot local interception CA"),
        "{subject}"
    );
    assert_eq!(cert.raw_serial().len(), SERIAL_LEN);
    let start = datetime!(2030-03-03 05:06:07 UTC);
    assert_eq!(time_of(cert.validity().not_before), start);
    assert_eq!(
        time_of(cert.validity().not_after),
        start + Duration::days(1 + 3 * 365)
    );
    assert_eq!(ca.not_before(), start);
}

#[test]
fn a_hostile_owner_cannot_break_the_subject() {
    let subject = CaSubject::new(
        "evil\n\u{1b}[31m\u{0}name-that-is-very-long-indeed-and-goes-on-and-on-forever",
    );
    let ca =
        CertificateAuthority::generate(&subject, &RingKeys::production_root(), &OsRandom, START)
            .expect("root");
    let cert = parse(ca.cert_der());
    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .expect("cn")
        .as_str()
        .expect("str")
        .to_owned();
    assert!(cn.len() <= 64, "{cn}");
    assert!(
        cn.chars().all(|c| c.is_ascii_graphic() || c == ' '),
        "{cn:?}"
    );
}

// --- Leaves ---------------------------------------------------------------

#[test]
fn a_leaf_is_what_browsers_accept() {
    let (minter, _clock) = production_minter(8);
    let leaf = minter.leaf(&dns("Shop.Example.TEST.")).expect("leaf");
    let cert = parse(leaf.leaf_der());
    let san = cert
        .subject_alternative_name()
        .expect("san")
        .expect("present");
    assert_eq!(
        san.value.general_names,
        [GeneralName::DNSName("shop.example.test")]
    );
    let bc = cert.basic_constraints().expect("bc").expect("present");
    assert!(!bc.value.ca);
    let ku = cert.key_usage().expect("ku").expect("present").value;
    assert!(ku.digital_signature() && !ku.key_cert_sign());
    let eku = cert
        .extended_key_usage()
        .expect("eku")
        .expect("present")
        .value;
    assert!(eku.server_auth && !eku.any && !eku.client_auth);
    assert_eq!(cert.raw_serial().len(), SERIAL_LEN);
    let root = parse(minter.authority().cert_der());
    assert_eq!(cert.issuer().as_raw(), root.subject().as_raw());
    let not_before = time_of(cert.validity().not_before);
    let not_after = time_of(cert.validity().not_after);
    assert_eq!(not_before, START - LEAF_BACKDATE);
    assert_eq!(not_after - not_before, LEAF_VALIDITY);
    assert_eq!(LEAF_VALIDITY, Duration::days(7));
    // Chain: leaf then root.
    let chain = &leaf.certified_key().cert;
    assert_eq!(chain.len(), 2);
    assert_eq!(&chain[1], minter.authority().cert_der());
}

#[test]
fn an_address_gets_an_ip_subject_alternative_name() {
    let (minter, _clock) = production_minter(8);
    for (addr, octets) in [
        (
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            vec![192, 0, 2, 10],
        ),
        (
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            Ipv6Addr::LOCALHOST.octets().to_vec(),
        ),
    ] {
        let leaf = minter.leaf(&ip(addr)).expect("leaf");
        let cert = parse(leaf.leaf_der());
        let san = cert
            .subject_alternative_name()
            .expect("san")
            .expect("present");
        assert_eq!(san.value.general_names, [GeneralName::IPAddress(&octets)]);
    }
    // An authority with an odd IPv4 spelling is the address, not a name.
    assert_eq!(
        LeafName::from_authority(b"127.1:443").expect("authority"),
        ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
    );
    assert_eq!(
        LeafName::from_authority(b"[::1]:8443").expect("authority"),
        ip(IpAddr::V6(Ipv6Addr::LOCALHOST))
    );
}

#[test]
fn a_long_name_has_no_common_name_but_still_verifies() {
    let label = "a".repeat(63);
    let long = format!("{label}.{label}.{label}.test");
    let (minter, clock) = production_minter(8);
    let leaf = minter.leaf(&dns(&long)).expect("leaf");
    let cert = parse(leaf.leaf_der());
    assert!(cert.subject().iter_common_name().next().is_none());
    let shared: SharedClock = clock;
    handshake(
        client_trusting(minter.authority().cert_der(), &shared),
        server_for(&minter, None),
        server_name(&long),
    )
    .expect("handshake");
}

#[test]
fn every_certificate_has_a_20_byte_positive_serial() {
    // 20 roots and 400 leaves, each with its own key: the old key-derived
    // serial was short about 1 time in 128.
    for _ in 0..20 {
        let (minter, _clock) = production_minter(1);
        let root_serial = parse(minter.authority().cert_der()).raw_serial().to_vec();
        assert_eq!(root_serial.len(), SERIAL_LEN);
        assert!(root_serial[0] & 0x80 == 0 && root_serial[0] != 0);
        for i in 0..20 {
            let leaf = minter.leaf(&dns(&format!("n{i}.test"))).expect("leaf");
            let serial = parse(leaf.leaf_der()).raw_serial().to_vec();
            assert_eq!(serial.len(), SERIAL_LEN);
            assert!(serial[0] & 0x80 == 0 && serial[0] != 0, "{serial:02x?}");
        }
    }
}

#[test]
fn validity_dates_follow_the_injected_clock() {
    let (minter, clock) = production_minter(8);
    let later = datetime!(2031-07-08 09:10:11.5 UTC);
    clock.set(later);
    let leaf = minter.leaf(&dns("clock.test")).expect("leaf");
    let cert = parse(leaf.leaf_der());
    let start = datetime!(2031-07-07 09:10:11 UTC);
    assert_eq!(time_of(cert.validity().not_before), start);
    assert_eq!(leaf.not_before(), start);
    assert_eq!(time_of(cert.validity().not_after), start + LEAF_VALIDITY);
}

#[test]
fn a_leaf_never_outlives_its_root() {
    let (minter, clock) = production_minter(8);
    // Days before the root ends, a full-length leaf would pass its end.
    let root_end = minter.authority().not_after();
    clock.set(root_end - Duration::days(5));
    let leaf = minter.leaf(&dns("late.test")).expect("leaf");
    assert_eq!(leaf.not_after(), root_end);
    // After the root's end, nothing is minted.
    clock.set(root_end + Duration::seconds(1));
    let err = minter.leaf(&dns("later.test")).expect_err("expired root");
    assert!(matches!(err, MintError::CaExpired { .. }), "{err:?}");
    assert!(err.to_string().contains("teapot ca regenerate"));
}

// --- Handshakes -----------------------------------------------------------

#[test]
fn a_client_trusting_only_the_root_accepts_a_minted_leaf() {
    let (minter, clock) = production_minter(8);
    let shared: SharedClock = clock;
    let client = client_trusting(minter.authority().cert_der(), &shared);
    handshake(
        client.clone(),
        server_for(&minter, None),
        server_name("example.test"),
    )
    .expect("by SNI");
    // The CONNECT authority is not used when there is an SNI.
    handshake(
        client,
        server_for(&minter, Some(dns("other.test"))),
        server_name("example.test"),
    )
    .expect("SNI wins over the fallback");

    // A client that trusts a different root refuses.
    let (other, _) = production_minter(1);
    let stranger = client_trusting(other.authority().cert_der(), &shared);
    let err = handshake(
        stranger,
        server_for(&minter, None),
        server_name("example.test"),
    )
    .expect_err("unknown root");
    assert!(
        matches!(err, rustls::Error::InvalidCertificate(_)),
        "{err:?}"
    );
}

#[test]
fn a_bare_ip_target_gets_an_ip_leaf_from_the_connect_authority() {
    let (minter, clock) = production_minter(8);
    let shared: SharedClock = clock;
    let client = client_trusting(minter.authority().cert_der(), &shared);
    let fallback = LeafName::from_authority(b"192.0.2.10:443").expect("authority");
    // rustls sends no SNI for an address, as TLS requires.
    handshake(
        client.clone(),
        server_for(&minter, Some(fallback)),
        server_name("192.0.2.10"),
    )
    .expect("IP leaf");
    // Without a CONNECT authority there is nothing to mint for.
    let err = handshake(client, server_for(&minter, None), server_name("192.0.2.10"))
        .expect_err("no name");
    assert!(
        !matches!(err, rustls::Error::InvalidCertificate(_)),
        "{err:?}"
    );
}

#[test]
fn a_leaf_expires_by_the_clock_and_the_cache_mints_a_new_one() {
    let (minter, clock) = production_minter(8);
    let shared: SharedClock = clock.clone();
    let name = dns("expiry.test");
    let first = minter.leaf(&name).expect("leaf");

    // Served from the cache until just before the refresh margin.
    clock.set(first.not_after() - REFRESH_MARGIN - Duration::seconds(1));
    assert!(Arc::ptr_eq(&first, &minter.leaf(&name).expect("cached")));
    assert_eq!(minter.minted(), 1);

    // Past its end, rustls (on the same clock) refuses the old leaf...
    clock.set(first.not_after() + Duration::seconds(1));
    let mut stale = ServerConfig::clone(&server_for(&minter, None));
    stale.cert_resolver = Arc::new(Fixed(first.certified_key()));
    let err = handshake(
        client_trusting(minter.authority().cert_der(), &shared),
        Arc::new(stale),
        server_name("expiry.test"),
    )
    .expect_err("expired");
    assert!(
        matches!(
            err,
            rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired | rustls::CertificateError::ExpiredContext { .. }
            )
        ),
        "{err:?}"
    );
    // ...and the cache mints a fresh one whose dates follow the clock.
    let second = minter.leaf(&name).expect("fresh");
    assert!(!Arc::ptr_eq(&first, &second));
    assert_eq!(minter.minted(), 2);
    assert_eq!(second.not_before(), clock.now_utc() - LEAF_BACKDATE);
    handshake(
        client_trusting(minter.authority().cert_der(), &shared),
        server_for(&minter, None),
        server_name("expiry.test"),
    )
    .expect("fresh leaf");
}

/// bn-1l8l9: a run of 30 days. A name in use is renewed every few days and is
/// good at every handshake, also for a client up to 3 days ahead; an idle one is
/// renewed when it is asked for again; a connection from the first day goes on.
#[test]
fn a_run_longer_than_a_leaf_renews_it_and_cuts_no_connection() {
    let (minter, clock) = production_minter(8);
    let shared: SharedClock = clock.clone();
    let root = minter.authority().cert_der().clone();
    let client = client_trusting(&root, &shared);
    let idle = minter.leaf(&dns("idle.test")).expect("leaf");
    let (mut c, mut s) = connect(
        client.clone(),
        server_for(&minter, None),
        server_name("busy.test"),
    )
    .expect("the long connection");

    for hour in 0..30 * 24 {
        let now = START + Duration::hours(hour);
        clock.set(now);
        let ahead: SharedClock = TestClock::new(now + REFRESH_MARGIN);
        for client in [client.clone(), client_trusting(&root, &ahead)] {
            handshake(client, server_for(&minter, None), server_name("busy.test"))
                .unwrap_or_else(|e| panic!("hour {hour}: {e}"));
        }
        // Both ways over the connection whose leaf is long out of date.
        c.writer().write_all(b"ping").expect("write");
        s.writer().write_all(b"pong").expect("write");
        let (mut up, mut down) = (Vec::new(), Vec::new());
        c.write_tls(&mut up).expect("write");
        s.write_tls(&mut down).expect("write");
        s.read_tls(&mut up.as_slice()).expect("read");
        c.read_tls(&mut down.as_slice()).expect("read");
        s.process_new_packets().expect("the server goes on");
        c.process_new_packets().expect("the client goes on");
        let (mut at_server, mut at_client) = ([0; 4], [0; 4]);
        s.reader().read_exact(&mut at_server).expect("ping");
        c.reader().read_exact(&mut at_client).expect("pong");
        assert_eq!((&at_server, &at_client), (b"ping", b"pong"));
    }
    // One at the start and one every 3 days, and the idle name's.
    assert_eq!(minter.minted(), 10 + 1);

    assert!(idle.not_after() < clock.now_utc());
    let again = minter.leaf(&dns("idle.test")).expect("leaf");
    assert!(!Arc::ptr_eq(&idle, &again));
    handshake(client, server_for(&minter, None), server_name("idle.test")).expect("renewed");
}

/// bn-1l8l9: how wrong a client's clock may be with a new leaf.
#[test]
fn a_client_may_be_a_day_behind_or_six_ahead() {
    // The root is not the reason: it has been valid for longer.
    let old = root(
        &RingKeys::production_root(),
        &OsRandom,
        START - Duration::days(60),
    );
    let root = old.cert_der().clone();
    let clock = TestClock::new(START);
    let leaves = RingKeys::production_leaf();
    let minter = minter_with(old, clock, leaves, OsRandom::shared(), 8);
    let minute = Duration::minutes(1);
    for (offset, accepted) in [
        (minute - Duration::days(1), true),
        (-minute - Duration::days(1), false),
        (-Duration::days(21), false),
        (Duration::days(6) - minute, true),
        (Duration::days(6) + minute, false),
        (Duration::days(21), false),
    ] {
        let theirs: SharedClock = TestClock::new(START + offset);
        let result = handshake(
            client_trusting(&root, &theirs),
            server_for(&minter, None),
            server_name("clock.test"),
        );
        assert_eq!(result.is_ok(), accepted, "{offset}: {result:?}");
    }
}

#[test]
fn a_clock_set_back_before_not_before_mints_again() {
    let (minter, clock) = production_minter(8);
    let name = dns("back.test");
    clock.set(START + Duration::days(10));
    let first = minter.leaf(&name).expect("leaf");
    clock.set(first.not_before() - Duration::hours(1));
    let second = minter.leaf(&name).expect("leaf");
    assert!(!Arc::ptr_eq(&first, &second));
}

/// A resolver that always serves one key.
#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

// --- The cache ------------------------------------------------------------

#[test]
fn invented_names_do_not_grow_the_cache_past_its_bound() {
    let (minter, _clock) = production_minter(32);
    for i in 0..1_000 {
        minter
            .leaf(&dns(&format!("invented-{i}.spray.test")))
            .expect("leaf");
        assert!(minter.cache().len() <= 32);
    }
    assert_eq!(minter.cache().len(), 32);
    assert_eq!(minter.minted(), 1_000);
    // The most recent names are still cached; the oldest are gone.
    let before = minter.minted();
    minter.leaf(&dns("invented-999.spray.test")).expect("hit");
    assert_eq!(minter.minted(), before);
    minter.leaf(&dns("invented-0.spray.test")).expect("miss");
    assert_eq!(minter.minted(), before + 1);
}

#[test]
fn the_default_bound_is_about_two_thousand() {
    assert_eq!(super::cache::DEFAULT_CAPACITY.get(), 2_000);
    let parts = MinterParts::production(TestClock::new(START));
    assert_eq!(parts.capacity.get(), 2_000);
}

#[test]
fn concurrent_requests_for_one_name_mint_once() {
    let (minter, _clock) = production_minter(64);
    let threads = 32;
    let barrier = Arc::new(Barrier::new(threads));
    // Collected so every thread is spawned before any is joined (the barrier
    // would otherwise never open).
    #[allow(clippy::needless_collect)]
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let minter = minter.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                minter.leaf(&dns("same.test")).expect("leaf")
            })
        })
        .collect();
    let leaves: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("join"))
        .collect();
    assert_eq!(minter.minted(), 1);
    assert!(leaves.iter().all(|l| Arc::ptr_eq(l, &leaves[0])));
}

#[test]
fn spellings_of_one_host_share_one_leaf() {
    let (minter, _clock) = production_minter(8);
    let a = minter.leaf(&dns("Example.COM.")).expect("a");
    let b = minter
        .certified_key_for_server_name(b"example.com")
        .expect("b");
    assert!(Arc::ptr_eq(&a.certified_key(), &b));
    let c = minter
        .leaf(&dns("ex\u{ff41}mple.com"))
        .expect("fullwidth a");
    assert!(Arc::ptr_eq(&a, &c));
    assert_eq!(minter.minted(), 1);
}

#[test]
fn hostile_server_names_are_refused_before_minting() {
    let (minter, _clock) = production_minter(8);
    let long_label = format!("{}.test", "a".repeat(64));
    let long_name = format!("{}.test", ["abcdefghi"; 30].join("."));
    let huge = "a".repeat(5_000);
    let table: &[(&[u8], NameError)] = &[
        (b"", NameError::Empty),
        (b".", NameError::Empty),
        (b"a b.test", NameError::ControlOrSpace(0x20)),
        (b"a\0.test", NameError::ControlOrSpace(0)),
        (b"evil\r\nHost: x", NameError::ControlOrSpace(0x0D)),
        (b"*.example.test", NameError::Wildcard),
        (b"user@evil.test", NameError::UserInfo),
        (b"%65vil.test", NameError::PercentEncoding),
        (b"evil.test/path", NameError::PathCharacter),
        (b"evil.test:443", NameError::Port),
        (b"[::1]", NameError::BadBrackets),
        (b"a..test", NameError::EmptyLabel),
        (b"a.test..", NameError::TooManyTrailingDots),
        (b"-a.test", NameError::BadLabel),
        (b"\xff\xfe.test", NameError::NotUtf8),
        (b"1.2.3.4.5", NameError::NumericHost),
        (long_label.as_bytes(), NameError::LabelTooLong),
        (long_name.as_bytes(), NameError::NameTooLong),
        (huge.as_bytes(), NameError::InputTooLong),
    ];
    for (raw, want) in table {
        let got = minter.certified_key_for_server_name(raw);
        assert_eq!(
            got.as_ref().err(),
            Some(&MintError::Name(want.clone())),
            "{:?}",
            String::from_utf8_lossy(raw)
        );
    }
    assert_eq!(minter.minted(), 0);
    assert!(minter.cache().is_empty());
    // Names that are odd but valid are minted: underscores, punycode, a
    // trailing dot.
    for ok in [
        "_dmarc.example.test",
        "xn--bcher-kva.example",
        "b\u{fc}cher.example",
        "single",
    ] {
        minter.leaf(&dns(ok)).expect(ok);
    }
}

#[test]
fn a_refused_sni_fails_the_handshake_without_falling_back() {
    let (minter, _clock) = production_minter(8);
    let resolver = minter.resolver(Some(dns("fallback.test")));
    assert!(matches!(
        resolver.name_for(Some("bad_.-x")),
        Err(MintError::Name(_))
    ));
    assert_eq!(
        resolver.name_for(None).expect("fallback"),
        dns("fallback.test")
    );
    assert!(matches!(
        minter.resolver(None).name_for(None),
        Err(MintError::Name(NameError::Empty))
    ));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Arbitrary SNI or authority bytes never panic, and never grow the cache
    /// past its bound.
    #[test]
    fn arbitrary_names_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..300)) {
        let minter = shared_prop_minter();
        let _ = minter.certified_key_for_server_name(&raw);
        if let Ok(name) = LeafName::from_authority(&raw) {
            let _ = minter.leaf(&name);
        }
        prop_assert!(minter.cache().len() <= 16);
    }

    /// Host-like strings (which reach rcgen far more often than random bytes)
    /// never panic either.
    #[test]
    fn host_like_names_never_panic(raw in "[a-zA-Z0-9_.:\\-\\[\\]]{0,80}") {
        let minter = shared_prop_minter();
        let _ = minter.certified_key_for_server_name(raw.as_bytes());
        prop_assert!(minter.cache().len() <= 16);
    }
}

fn shared_prop_minter() -> Arc<Minter> {
    static MINTER: OnceLock<Arc<Minter>> = OnceLock::new();
    MINTER.get_or_init(|| production_minter(16).0).clone()
}

// --- Determinism ----------------------------------------------------------

#[test]
fn with_ed25519_two_mints_for_one_name_have_equal_length() {
    let keys = RingKeys::ed25519();
    let mint_once = |seed: u64| {
        let rng = SeededRandom::new(seed);
        let ca = root(&keys, rng.as_ref(), START);
        let minter = minter_with(ca, TestClock::new(START), keys, rng, 4);
        let leaf = minter.leaf(&dns("same.example.test")).expect("leaf");
        (
            minter.authority().cert_der().len(),
            leaf.leaf_der().to_vec(),
        )
    };
    let (root_a, leaf_a) = mint_once(7);
    let (root_b, leaf_b) = mint_once(7);
    let (root_c, leaf_c) = mint_once(8);
    assert_eq!(root_a, root_b);
    assert_eq!(root_a, root_c);
    assert_eq!(leaf_a.len(), leaf_b.len());
    assert_eq!(leaf_a.len(), leaf_c.len());
    // The injected randomness fixes the serial.
    assert_eq!(parse(&leaf_a).raw_serial(), parse(&leaf_b).raw_serial());
    assert_ne!(parse(&leaf_a).raw_serial(), parse(&leaf_c).raw_serial());

    // Re-minting one name after it expires gives the same length too.
    let rng = SeededRandom::new(1);
    let ca = root(&keys, rng.as_ref(), START);
    let clock = TestClock::new(START);
    let minter = minter_with(ca, clock.clone(), keys, rng, 4);
    let first = minter.leaf(&dns("same.example.test")).expect("first");
    clock.advance(Duration::days(400));
    let second = minter.leaf(&dns("same.example.test")).expect("second");
    assert!(!Arc::ptr_eq(&first, &second));
    assert_eq!(first.leaf_der().len(), second.leaf_der().len());
    assert_eq!(first.leaf_der().len(), leaf_a.len());
}

#[test]
fn many_ed25519_leaves_all_have_one_length() {
    // A cache of one and two names of equal length: every request is a new
    // mint with a new key and serial.
    let keys = RingKeys::ed25519();
    let ca = root(&keys, &OsRandom, START);
    let minter = minter_with(ca, TestClock::new(START), keys, OsRandom::shared(), 1);
    let mut lengths = std::collections::BTreeSet::new();
    for i in 0..200 {
        let name = if i % 2 == 0 { "one.test" } else { "two.test" };
        lengths.insert(minter.leaf(&dns(name)).expect("leaf").leaf_der().len());
    }
    assert_eq!(minter.minted(), 200);
    assert_eq!(lengths.len(), 1, "{lengths:?}");
}

// --- Real clients (manual) ------------------------------------------------

/// Serves minted leaves on loopback to curl, and to Chromium when
/// `TEAPOT_CHROME` names a `chrome-headless-shell` binary (it must support
/// `--dump-dom` and exit; Chrome's own `--headless=new` does not). Chromium
/// loads each page twice: with the root's key pinned, as `teapot browser` does,
/// and with the root installed in its NSS database and nothing pinned, so that
/// Chromium itself verifies the chain (this needs `certutil`). Run with
/// `cargo test -p teapot-engine --lib ca::tests::real_chromium_and_curl -- --ignored`.
#[test]
#[ignore = "runs curl, and Chromium when TEAPOT_CHROME is set"]
fn real_chromium_and_curl_accept_leaves_for_a_name_and_a_bare_ip() {
    use std::io::{Read as _, Write as _};
    use std::process::Command;

    use base64::Engine as _;
    use sha2::Digest as _;

    let clock = crate::clock::SystemClock::shared();
    let tmp = tempfile::tempdir().expect("tmp");
    let store = CaStore::at(tmp.path().join("ca"));
    let (ca, _) = store
        .load_or_create(
            &subject(),
            &RingKeys::production_root(),
            &OsRandom,
            clock.now_utc(),
        )
        .expect("ca");
    let spki =
        base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(ca.spki_der()));
    let leaves = RingKeys::production_leaf();
    let minter = minter_with(ca, clock, leaves, OsRandom::shared(), 16);
    // The fallback is what bn-3cn passes from `CONNECT 127.0.0.1:port`.
    let config = server_for(&minter, Some(ip(IpAddr::V4(Ipv4Addr::LOCALHOST))));
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let config = config.clone();
            std::thread::spawn(move || {
                let Ok(conn) = ServerConnection::new(config) else {
                    return;
                };
                let mut tls = rustls::StreamOwned::new(conn, stream);
                let mut seen = Vec::new();
                let mut buf = [0_u8; 4096];
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => seen.extend_from_slice(&buf[..n]),
                    }
                }
                let body = "<html><body>teapot-ok</body></html>";
                let _ = write!(
                    tls,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });

    let cacert = store.cert_path();
    let urls = [
        format!("https://example.test:{port}/"),
        format!("https://127.0.0.1:{port}/"),
    ];
    for url in &urls {
        let out = Command::new("curl")
            .args(["-sS", "--max-time", "10", "--cacert"])
            .arg(&cacert)
            .args(["--resolve", &format!("example.test:{port}:127.0.0.1"), url])
            .output()
            .expect("curl");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("teapot-ok"),
            "curl {url}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        eprintln!("curl accepted {url}");
    }

    if let Some(chrome) = std::env::var_os("TEAPOT_CHROME") {
        chromium_verifies(&chrome, &urls, &cacert, &spki, tmp.path());
    }
}

/// Loads each of `urls` in Chromium: with the root's key pinned, with the root
/// installed in its NSS database, and with neither, which must fail.
fn chromium_verifies(
    chrome: &std::ffi::OsStr,
    urls: &[String],
    cacert: &std::path::Path,
    spki: &str,
    dir: &std::path::Path,
) {
    use std::process::Command;

    // Two homes: one trusts the root, and one trusts nothing.
    let [trusting, bare] = ["trusting", "bare"].map(|name| {
        let db = dir.join(name).join(".pki/nssdb");
        std::fs::create_dir_all(&db).expect("NSS directory");
        let certutil = |args: &[&str]| {
            let out = Command::new("certutil")
                .arg("-d")
                .arg(format!("sql:{}", db.display()))
                .args(args)
                .output()
                .expect("certutil");
            assert!(out.status.success(), "certutil {args:?}: {out:?}");
        };
        certutil(&["-N", "--empty-password"]);
        if name == "trusting" {
            let cert = cacert.to_str().expect("UTF-8");
            certutil(&["-A", "-n", "root", "-t", "C,,", "-i", cert]);
        }
        dir.join(name)
    });
    let pin = format!("--ignore-certificate-errors-spki-list={spki}");
    for (url, home, pin, loads) in urls.iter().flat_map(|url| {
        [
            (url, &bare, Some(&pin), true),
            (url, &trusting, None, true),
            // Shows that the two above mean something.
            (url, &bare, None, false),
        ]
    }) {
        let profile = tempfile::tempdir().expect("profile");
        let out = Command::new(chrome)
            .env("HOME", home)
            .env_remove("XDG_DATA_HOME")
            .args([
                "--no-first-run",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-sync",
                "--dump-dom",
                // Loopback only: every other name fails to resolve.
                "--host-resolver-rules=MAP example.test 127.0.0.1, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
            ])
            .arg(format!("--user-data-dir={}", profile.path().display()))
            .args(pin)
            .arg(url)
            .output()
            .expect("chrome");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let what = format!("{url}, home {}, pin {}", home.display(), pin.is_some());
        assert_eq!(stdout.contains("teapot-ok"), loads, "{what}: {stdout}");
        eprintln!("Chromium, {what}: loaded {loads}");
    }
}
