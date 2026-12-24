//! The per-install CA: generated on first use in `<data>/ca/`
//! (`~/.local/share/teapot/ca/`), never in a project.
//!
//! The CA private key is the most sensitive file teapot owns: anyone who has it
//! can intercept the user's TLS wherever the root is trusted. So:
//!
//! * It is generated locally ([`KeySource`]; production ECDSA P-384, see
//!   [`RingKeys::production_root`](super::mint::RingKeys::production_root)) and
//!   never leaves the machine except through `ca export --with-key` (plan 13,
//!   bn-p77), which reads it with [`CertificateAuthority::private_key_pem`].
//! * A root is only ever replaced by `ca regenerate`. Roots made before
//!   bn-1it7i are P-256: they load, sign and export as before, and nothing
//!   rewrites their files, because every device that trusts such a root would
//!   stop trusting teapot. `doctor` and `ca show` name the key
//!   ([`CertificateAuthority::key_type`]) and say how to change it.
//! * The directory is created mode 0700 and the key file mode 0600 by the call
//!   that creates them (no `chmod` afterwards, so there is no moment when either
//!   is wider). Both files are written to a temporary name, synced and renamed,
//!   so a reader never sees half a file.
//! * Loading refuses a key file or directory that is a symbolic link, or that
//!   group or others can access, with a typed error that names the fix. The file
//!   that is read is checked to be the one that was inspected (same device and
//!   inode), so it cannot be swapped between the check and the read. The
//!   directory, the key and the certificate must also belong to the current
//!   user (`getuid`), so a file planted by another account is never used.
//! * No `Debug` or `Display` here prints key material; [`SecretPem`] redacts
//!   itself.
//!
//! The root is constrained: CA with path length 0 (it can sign leaves, not
//! other CAs), key usage certificate signing and CRL signing only, a subject
//! that says it is a local teapot interception root for one user, and a
//! validity of [`ROOT_VALIDITY`] from one day before creation. The plan asks
//! for no name constraints, and they would defeat the purpose (the root must
//! sign for any host the user visits), so there are none.
//!
//! Files: `teapot-ca.key` (PKCS #8 PEM, 0600) and `teapot-ca.pem` (the
//! certificate, 0644: it is public, and `teapot run` points other programs at
//! it).
//!
//! Owner: bn-2t4. Read by bn-p77 (`ca show|export|regenerate`), bn-1a5 (SPKI
//! pin), bn-2sw (`doctor`: expiry and key mode) and bn-ra2 (setup page).

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PublicKeyData,
};
use rustls::pki_types::CertificateDer;
use teapot_core::dirs::{DirsError, Env, data_dir};
use time::{Duration, OffsetDateTime};

use super::key_type::KeyType;
use super::mint::{KeySource, whole_seconds};
use super::root_key::RootKey;
use super::serial::{RandomError, Randomness, fixed_len_serial};

/// Name of the CA directory under the data directory.
pub const CA_DIR: &str = "ca";
/// File name of the private key.
pub const KEY_FILE: &str = "teapot-ca.key";
/// File name of the certificate.
pub const CERT_FILE: &str = "teapot-ca.pem";

/// Mode of the CA directory.
pub const DIR_MODE: u32 = 0o700;
/// Mode of the key file.
pub const KEY_MODE: u32 = 0o600;
/// Mode of the certificate file.
pub const CERT_MODE: u32 = 0o644;

/// How long a new root is valid. Bounded so a forgotten root stops working;
/// `teapot doctor` warns before the end (bn-2sw) and `teapot ca regenerate`
/// makes a new one.
pub const ROOT_VALIDITY: Duration = Duration::days(3 * 365);

/// How far before creation a new root's validity starts (client clock skew).
pub const ROOT_BACKDATE: Duration = Duration::days(1);

/// Largest key or certificate file read, in bytes. Ours, P-384 included, are
/// about 1 KiB at most.
const MAX_FILE_BYTES: u64 = 64 * 1024;

/// Organization of every root.
const ROOT_ORGANIZATION: &str = "teapot local interception CA";
/// Common name of every root, before the owner.
const ROOT_COMMON_NAME: &str = "teapot interception root";
/// Longest common name (the X.509 upper bound).
const MAX_COMMON_NAME: usize = 64;

/// What goes in a new root's subject besides the fixed teapot wording: who
/// and which machine it is for, such as `bob@laptop`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CaSubject {
    owner: String,
}

impl CaSubject {
    /// A subject naming `owner`. Only printable ASCII is kept, and the common
    /// name is cut to 64 characters.
    #[must_use]
    pub fn new(owner: &str) -> Self {
        Self {
            owner: owner
                .chars()
                .filter(|c| c.is_ascii_graphic() || *c == ' ')
                .collect(),
        }
    }

    fn common_name(&self) -> String {
        let mut name = if self.owner.is_empty() {
            ROOT_COMMON_NAME.to_owned()
        } else {
            format!("{ROOT_COMMON_NAME} for {}", self.owner)
        };
        name.truncate(MAX_COMMON_NAME);
        name
    }
}

/// Where the CA files live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaStore {
    dir: PathBuf,
    /// The uid that must own the directory and both files.
    owner: u32,
}

impl CaStore {
    /// The default location, `<data>/ca` (plan 6.3: never in a project).
    ///
    /// # Errors
    ///
    /// [`DirsError`] when the data directory cannot be worked out.
    pub fn default_location(env: &Env) -> Result<Self, DirsError> {
        data_dir(env).map(|data| Self::under_data_dir(&data))
    }

    /// `<data>/ca` for a given data directory.
    #[must_use]
    pub fn under_data_dir(data: &Path) -> Self {
        Self::at(data.join(CA_DIR))
    }

    /// A store in `dir` itself (tests).
    #[must_use]
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            owner: rustix::process::getuid().as_raw(),
        }
    }

    /// The same store, expecting `uid` as the owner of its files instead of
    /// the current user. Tests use it to simulate a foreign owner without
    /// root.
    #[must_use]
    pub const fn with_owner(mut self, uid: u32) -> Self {
        self.owner = uid;
        self
    }

    /// The CA directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The key file.
    #[must_use]
    pub fn key_path(&self) -> PathBuf {
        self.dir.join(KEY_FILE)
    }

    /// The certificate file (what `teapot run` and `ca export` hand out).
    #[must_use]
    pub fn cert_path(&self) -> PathBuf {
        self.dir.join(CERT_FILE)
    }

    /// Load the CA, or make and store one if there is none yet. The flag is
    /// true when a new one was made (the caller tells the user to trust it).
    ///
    /// # Errors
    ///
    /// [`CaError`] when the files exist but cannot be used, or when a new CA
    /// cannot be written. An incomplete pair (one file without the other) is an
    /// error, not a reason to overwrite.
    pub fn load_or_create(
        &self,
        subject: &CaSubject,
        keys: &dyn KeySource,
        rng: &dyn Randomness,
        now: OffsetDateTime,
    ) -> Result<(CertificateAuthority, bool), CaError> {
        let key_exists = exists_no_follow(&self.key_path())?;
        let cert_exists = exists_no_follow(&self.cert_path())?;
        match (key_exists, cert_exists) {
            (true, true) => self.load().map(|ca| (ca, false)),
            (false, false) => self
                .regenerate(subject, keys, rng, now)
                .map(|ca| (ca, true)),
            _ => Err(CaError::Incomplete {
                dir: self.dir.clone(),
            }),
        }
    }

    /// Load the CA from disk, refusing unsafe files.
    ///
    /// # Errors
    ///
    /// [`CaError`]: missing, unsafe, unreadable or mismatched files.
    pub fn load(&self) -> Result<CertificateAuthority, CaError> {
        check_dir(&self.dir, self.owner)?;
        let key_pem = read_checked(&self.key_path(), true, self.owner)?;
        let cert_pem = read_checked(&self.cert_path(), false, self.owner)?;
        CertificateAuthority::from_pem(&cert_pem, &key_pem).map_err(|kind| CaError::Invalid {
            dir: self.dir.clone(),
            kind,
        })
    }

    /// Make a new CA and store it, replacing any that is there. The old root
    /// stops working for anything that trusted it only.
    ///
    /// The caller asks the user first (`ca regenerate` is a level 2 command,
    /// plan 7). A running engine keeps using its old CA until it builds a new
    /// [`Minter`](super::resolver::Minter) (bn-p77).
    ///
    /// # Errors
    ///
    /// [`CaError`] when generation or writing fails, or the directory is unsafe.
    pub fn regenerate(
        &self,
        subject: &CaSubject,
        keys: &dyn KeySource,
        rng: &dyn Randomness,
        now: OffsetDateTime,
    ) -> Result<CertificateAuthority, CaError> {
        let ca = CertificateAuthority::generate(subject, keys, rng, now)?;
        create_dir(&self.dir)?;
        check_dir(&self.dir, self.owner)?;
        let key_pem = ca.private_key_pem();
        // Both files go to temporary names first, then are renamed key first:
        // a crash between the renames leaves a pair that `load` reports as
        // mismatched, never a silently wrong root.
        let key_tmp = write_new(&self.dir, KEY_FILE, key_pem.expose().as_bytes(), KEY_MODE)?;
        let cert_tmp = match write_new(&self.dir, CERT_FILE, ca.cert_pem().as_bytes(), CERT_MODE) {
            Ok(tmp) => tmp,
            Err(err) => {
                let _ = fs::remove_file(&key_tmp);
                return Err(err);
            }
        };
        rename(&key_tmp, &self.key_path())?;
        rename(&cert_tmp, &self.cert_path())?;
        sync_dir(&self.dir)?;
        Ok(ca)
    }
}

/// The root certificate and its signing key, in memory.
pub struct CertificateAuthority {
    issuer: Issuer<'static, RootKey>,
    cert_der: CertificateDer<'static>,
    cert_pem: String,
    key_type: KeyType,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
}

impl CertificateAuthority {
    /// A new root, in memory only (lab tests, and the first step of
    /// [`CaStore::regenerate`]).
    ///
    /// # Errors
    ///
    /// [`CaError::Generate`] or [`CaError::Random`].
    pub fn generate(
        subject: &CaSubject,
        keys: &dyn KeySource,
        rng: &dyn Randomness,
        now: OffsetDateTime,
    ) -> Result<Self, CaError> {
        let now = whole_seconds(now);
        let key = keys.generate().map_err(CaError::Generate)?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::OrganizationName, ROOT_ORGANIZATION);
        dn.push(DnType::CommonName, subject.common_name());
        params.distinguished_name = dn;
        params.serial_number = Some(fixed_len_serial(rng)?);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = now - ROOT_BACKDATE;
        params.not_after = now + ROOT_VALIDITY;
        let cert = params.self_signed(&key).map_err(CaError::Generate)?;
        let key_type = x509_parser::parse_x509_certificate(cert.der())
            .map_or(KeyType::Other, |(_, x509)| KeyType::of(&x509));
        Ok(Self {
            key_type,
            cert_der: cert.der().clone(),
            cert_pem: cert.pem(),
            not_before: params.not_before,
            not_after: params.not_after,
            issuer: Issuer::new(params, RootKey::new(key)),
        })
    }

    /// A root from its certificate and key in PEM. Checks that the certificate
    /// is a CA and that the key is the one it certifies.
    ///
    /// # Errors
    ///
    /// The [`InvalidCa`] reason.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, InvalidCa> {
        let key = KeyPair::from_pem(key_pem).map_err(|_| InvalidCa::Key)?;
        let block = pem_cert_der(cert_pem)?;
        let cert_der = CertificateDer::from(block);
        let (rest, x509) =
            x509_parser::parse_x509_certificate(&cert_der).map_err(|_| InvalidCa::Certificate)?;
        if !rest.is_empty() {
            return Err(InvalidCa::Certificate);
        }
        if !x509.is_ca() {
            return Err(InvalidCa::NotCa);
        }
        if x509.public_key().raw != key.subject_public_key_info().as_slice() {
            return Err(InvalidCa::Mismatch);
        }
        let key_type = KeyType::of(&x509);
        let validity = x509.validity();
        let not_before = OffsetDateTime::from_unix_timestamp(validity.not_before.timestamp())
            .map_err(|_| InvalidCa::Certificate)?;
        let not_after = OffsetDateTime::from_unix_timestamp(validity.not_after.timestamp())
            .map_err(|_| InvalidCa::Certificate)?;
        drop(x509);
        let issuer = Issuer::from_ca_cert_der(&cert_der, RootKey::new(key))
            .map_err(|_| InvalidCa::Certificate)?;
        Ok(Self {
            issuer,
            cert_pem: pem_of(&cert_der),
            cert_der,
            key_type,
            not_before,
            not_after,
        })
    }

    /// The root certificate, DER.
    #[must_use]
    pub const fn cert_der(&self) -> &CertificateDer<'static> {
        &self.cert_der
    }

    /// The root certificate, PEM: what `ca export` writes by default.
    #[must_use]
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// The root's `SubjectPublicKeyInfo`, DER: hashed for Chromium's
    /// `--ignore-certificate-errors-spki-list` (bn-1a5) and for display.
    #[must_use]
    pub fn spki_der(&self) -> Vec<u8> {
        self.issuer.key().subject_public_key_info()
    }

    /// The kind of the root's key, for `doctor`.
    #[must_use]
    pub const fn key_type(&self) -> KeyType {
        self.key_type
    }

    /// Start of the root's validity.
    #[must_use]
    pub const fn not_before(&self) -> OffsetDateTime {
        self.not_before
    }

    /// End of the root's validity (`doctor` warns as it nears, bn-2sw).
    #[must_use]
    pub const fn not_after(&self) -> OffsetDateTime {
        self.not_after
    }

    /// The private key in PEM. Only for `ca export --with-key`, a level 3
    /// command behind typed confirmation (plan 7, bn-p77), and for writing the
    /// key file here. Never log it.
    #[must_use]
    pub fn private_key_pem(&self) -> SecretPem {
        SecretPem(self.issuer.key().pair().serialize_pem())
    }

    /// The signer for leaves.
    pub(super) const fn issuer(&self) -> &Issuer<'static, RootKey> {
        &self.issuer
    }
}

impl fmt::Debug for CertificateAuthority {
    /// Leaves out the key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateAuthority")
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .field("key", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// A private key in PEM. Its `Debug` prints `[redacted]`; read it only with
/// [`SecretPem::expose`], to write it where the user asked.
pub struct SecretPem(String);

impl SecretPem {
    /// The PEM text.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretPem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretPem([redacted])")
    }
}

/// Why the CA files are not a usable root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InvalidCa {
    /// The key file is not a PKCS #8 PEM key teapot can use.
    #[error("the key file is not a usable PKCS #8 private key")]
    Key,
    /// The certificate file is not one PEM certificate.
    #[error("the certificate file is not a PEM certificate")]
    Certificate,
    /// The certificate is not a CA.
    #[error("the certificate is not a CA certificate")]
    NotCa,
    /// The key does not belong to the certificate.
    #[error("the key does not match the certificate")]
    Mismatch,
}

/// The CA could not be loaded, created or stored.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CaError {
    /// A file or directory is a symbolic link.
    #[error(
        "{path} is a symbolic link; teapot does not follow links for its CA. Remove it and run `teapot ca regenerate`"
    )]
    Symlink {
        /// The link.
        path: PathBuf,
    },
    /// The CA directory can be read or searched by group or others.
    #[error("{path} has mode {mode:o}, which lets other users in; run `chmod 700 {path}`")]
    DirTooOpen {
        /// The directory.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// The CA directory or a CA file belongs to another user.
    #[error(
        "{path} belongs to uid {uid}, not to you (uid {expected}); teapot will not use a CA another account could have planted or read. Remove it and run `teapot ca regenerate`, or `chown` it to yourself if you know it is yours"
    )]
    NotOwned {
        /// The path.
        path: PathBuf,
        /// Its owner.
        uid: u32,
        /// The current user.
        expected: u32,
    },
    /// The key file can be read or written by group or others.
    #[error(
        "{path} has mode {mode:o}, which lets other users read the CA key; run `chmod 600 {path}`, and `teapot ca regenerate` if anyone else may have copied it"
    )]
    KeyTooOpen {
        /// The key file.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// The path is not a regular file (or not a directory, for the CA
    /// directory).
    #[error("{path} is not a {expected}")]
    WrongType {
        /// The path.
        path: PathBuf,
        /// What was expected there.
        expected: &'static str,
    },
    /// A file is over the size limit.
    #[error("{path} is too large to be a teapot CA file")]
    TooLarge {
        /// The file.
        path: PathBuf,
    },
    /// The file changed between the check and the read.
    #[error("{path} changed while it was being read; try again")]
    Changed {
        /// The file.
        path: PathBuf,
    },
    /// Only one of the key and the certificate exists.
    #[error(
        "the CA in {dir} is incomplete (key or certificate missing); run `teapot ca regenerate`"
    )]
    Incomplete {
        /// The CA directory.
        dir: PathBuf,
    },
    /// The files exist but are not a usable root.
    #[error("the CA in {dir} cannot be used: {kind}; run `teapot ca regenerate`")]
    Invalid {
        /// The CA directory.
        dir: PathBuf,
        /// Why.
        kind: InvalidCa,
    },
    /// rcgen could not make the key or the certificate.
    #[error("CA generation failed: {0}")]
    Generate(rcgen::Error),
    /// No random bytes for the serial.
    #[error(transparent)]
    Random(#[from] RandomError),
    /// A file system call failed.
    #[error("{path}: {source}")]
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> CaError + '_ {
    move |source| CaError::Io {
        path: path.to_owned(),
        source,
    }
}

/// Whether `path` exists, without following a link (a link counts, so that
/// `load` reports it).
fn exists_no_follow(path: &Path) -> Result<bool, CaError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(io_err(path)(err)),
    }
}

/// Create the CA directory (and missing parents) mode 0700 from the start.
fn create_dir(dir: &Path) -> Result<(), CaError> {
    DirBuilder::new()
        .recursive(true)
        .mode(DIR_MODE)
        .create(dir)
        .map_err(io_err(dir))
}

/// The CA directory must be a real directory that only its owner can enter.
fn check_dir(dir: &Path, owner: u32) -> Result<(), CaError> {
    let meta = fs::symlink_metadata(dir).map_err(io_err(dir))?;
    if meta.file_type().is_symlink() {
        return Err(CaError::Symlink {
            path: dir.to_owned(),
        });
    }
    if !meta.is_dir() {
        return Err(CaError::WrongType {
            path: dir.to_owned(),
            expected: "directory",
        });
    }
    check_owner(dir, &meta, owner)?;
    let mode = meta.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(CaError::DirTooOpen {
            path: dir.to_owned(),
            mode,
        });
    }
    Ok(())
}

/// Read a CA file: a regular file, not a link, owned by `owner`, and for the
/// key (`private`) mode no wider than 0600.
fn read_checked(path: &Path, private: bool, owner: u32) -> Result<String, CaError> {
    let meta = fs::symlink_metadata(path).map_err(io_err(path))?;
    if meta.file_type().is_symlink() {
        return Err(CaError::Symlink {
            path: path.to_owned(),
        });
    }
    if !meta.is_file() {
        return Err(CaError::WrongType {
            path: path.to_owned(),
            expected: "regular file",
        });
    }
    check_owner(path, &meta, owner)?;
    let mode = meta.permissions().mode() & 0o7777;
    if private && mode & 0o077 != 0 {
        return Err(CaError::KeyTooOpen {
            path: path.to_owned(),
            mode,
        });
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(CaError::TooLarge {
            path: path.to_owned(),
        });
    }
    let file = File::open(path).map_err(io_err(path))?;
    let opened = file.metadata().map_err(io_err(path))?;
    if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
        return Err(CaError::Changed {
            path: path.to_owned(),
        });
    }
    let mut text = String::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(io_err(path))?;
    if text.len() as u64 > MAX_FILE_BYTES {
        return Err(CaError::TooLarge {
            path: path.to_owned(),
        });
    }
    Ok(text)
}

/// [`read_checked`] for the tests' per-file owner check.
#[cfg(test)]
pub(super) fn read_ca_file_for_test(path: &Path, owner: u32) -> Result<String, CaError> {
    read_checked(path, false, owner)
}

/// `path` must belong to `owner`.
fn check_owner(path: &Path, meta: &fs::Metadata, owner: u32) -> Result<(), CaError> {
    if meta.uid() == owner {
        Ok(())
    } else {
        Err(CaError::NotOwned {
            path: path.to_owned(),
            uid: meta.uid(),
            expected: owner,
        })
    }
}

/// Write `bytes` to a new temporary file in `dir`, created with `mode` and
/// synced. Returns its path, for the caller to rename into place.
fn write_new(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> Result<PathBuf, CaError> {
    let tmp = dir.join(format!(".{name}.new"));
    // A leftover from a crash: in our own 0700 directory, so ours to remove.
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(io_err(&tmp)(err)),
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(io_err(&tmp))?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    if let Err(err) = written {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(io_err(&tmp)(err));
    }
    Ok(tmp)
}

fn rename(from: &Path, to: &Path) -> Result<(), CaError> {
    fs::rename(from, to).map_err(io_err(to))
}

fn sync_dir(dir: &Path) -> Result<(), CaError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(io_err(dir))
}

/// The DER of the one `CERTIFICATE` block in `text`.
fn pem_cert_der(text: &str) -> Result<Vec<u8>, InvalidCa> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let start = text.find(BEGIN).ok_or(InvalidCa::Certificate)? + BEGIN.len();
    let len = text[start..].find(END).ok_or(InvalidCa::Certificate)?;
    let rest = &text[start + len + END.len()..];
    if rest.contains("-----BEGIN") {
        return Err(InvalidCa::Certificate);
    }
    let body: String = text[start..start + len]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    base64_decode(&body).ok_or(InvalidCa::Certificate)
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}

/// PEM for a certificate, as rcgen writes it.
fn pem_of(der: &CertificateDer<'_>) -> String {
    use base64::Engine as _;
    let body = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}
