//! `ca show|export|install|regenerate` handlers; `--with-key` is level 3.
//!
//! What the handlers promise:
//!
//! - `show` and `install` never read the key into a result. `install` prints
//!   the per-platform steps and runs none of them: trust stores are user and
//!   system configuration, and teapot never runs `sudo`.
//! - `export` gives out the public certificate. With `--with-key` the registry
//!   has already demanded the typed confirmation (the level comes from
//!   [`teapot_api::registry::Command::destructive`]); this code then writes the
//!   key only to a file it creates mode 0600 and refuses to replace. The key is
//!   never in the result, the advice or the audit record (the audit log keeps
//!   the arguments, which hold paths only).
//! - `regenerate` replaces the root through [`CaStore::regenerate`] (temporary
//!   files, key mode 0600, renamed into place) and tells a running engine to
//!   switch to it through [`CaHost::adopt`].
//!
//! # Context
//!
//! The handlers are written once over [`CaHost`], which says where the CA
//! directory is, which clock and subject to use, and how to hand a new root to
//! a running engine. [`Offline`] implements it from the process environment
//! (`XDG_DATA_HOME`, else `HOME`), so tests and the process tests inject the
//! location through the environment of the child. [`ca_handlers!`] stamps out
//! the four [`Handler`] impls for a context type, because the orphan rule
//! allows them only for a concrete local type.
//!
//! bn-1kw: the engine's context implements [`CaHost`] (with `adopt` building a
//! `Minter::new(ca, MinterParts::production(clock))` and swapping it in, and
//! `relative_paths_ok` false, since the engine's working directory is not the
//! caller's) and invokes `ca_handlers!` for itself. Until it exists `adopt`
//! reports that no engine was updated.
//!
//! Owner: bn-p77.

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::future::{Ready, ready};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};
use teapot_api::commands::ca::{
    CaExportArgs, CaExported, CaFile, CaInfo, CaInstallArgs, CaInstructions, CaRegenerateArgs,
    CaRegenerated, CaRemovalArgs, CaRemovalSteps, CaSummary, ExportedKey, InstallTarget, Platform,
};
use teapot_api::registry::{
    Advice, AdviceLevel, ArgClass, CommandError, CommandLine, ErrorClass, Failure, Reply,
};
use teapot_core::dirs::{DirsError, Env};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::Offline;
use crate::ca::authority::{
    CERT_MODE, CaError, CaStore, CaSubject, CertificateAuthority, DIR_MODE, KEY_MODE,
};
use crate::ca::key_type::KeyType;
use crate::ca::mint::RingKeys;
use crate::ca::serial::OsRandom;
use crate::clock::{SharedClock, SystemClock};

/// Largest CA file `show` will read, as in the store.
const MAX_FILE_BYTES: u64 = 64 * 1024;

/// The name under which the root is stored in NSS databases.
const NSS_NICKNAME: &str = "teapot interception root";
// A root is installed under `NSS_NICKNAME` plus the start of its fingerprint.

/// Said about a P-256 root by `ca show` and `doctor`. It is information: teapot
/// uses the root as before, and only `ca regenerate` replaces it.
pub(super) const P256_ROOT_NOTE: &str = "New roots use ECDSA P-384, because a root is trusted for years and current guidance for CA keys is P-384 or stronger. teapot keeps using this root until you replace it: run `teapot ca regenerate`, then on each device remove the old root and install the new one";

/// What the handlers need from their surroundings; see the module docs.
pub trait CaHost: Sync {
    /// The CA's location.
    ///
    /// # Errors
    ///
    /// A system error when no data directory can be worked out.
    fn ca_store(&self) -> Result<CaStore, CommandError>;

    /// "Now", for expiry and for a new root's validity.
    fn clock(&self) -> SharedClock {
        SystemClock::shared()
    }

    /// The owner named in a new root's subject.
    fn subject(&self) -> CaSubject {
        CaSubject::default()
    }

    /// Whether a relative path argument means something. True where the
    /// handler runs in the caller's own process; an engine must say false,
    /// because its working directory is not the caller's.
    fn relative_paths_ok(&self) -> bool {
        false
    }

    /// Hands a newly generated root to a running engine, which must swap to a
    /// new `Minter` for it. Returns whether an engine now uses it.
    ///
    /// bn-1kw: implemented by the engine context; the offline path has no
    /// engine to update.
    fn adopt(&self, ca: &Arc<CertificateAuthority>) -> bool {
        let _ = ca;
        false
    }
}

impl CaHost for Offline {
    fn ca_store(&self) -> Result<CaStore, CommandError> {
        let env: Env = std::env::vars_os().collect();
        CaStore::default_location(&env)
            .map_err(CaCommandError::Location)
            .map_err(CommandError::from)
    }

    fn subject(&self) -> CaSubject {
        CaSubject::new(&std::env::var("USER").unwrap_or_default())
    }

    fn relative_paths_ok(&self) -> bool {
        true
    }
}

/// Why a `ca` command failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CaCommandError {
    /// No data directory.
    #[error("{0}")]
    Location(DirsError),
    /// There is no CA yet.
    #[error("there is no CA in {dir}")]
    Missing {
        /// Where it should be.
        dir: PathBuf,
    },
    /// The store refused or failed.
    #[error(transparent)]
    Ca(#[from] CaError),
    /// `--with-key` without `--key-out`.
    #[error("--with-key needs --key-out: the key is only ever written to a new file")]
    KeyDestinationRequired,
    /// `--key-out` without `--with-key`.
    #[error("--key-out only makes sense with --with-key")]
    KeyOutWithoutKey,
    /// The key and certificate would go to the same file.
    #[error("the certificate and the key cannot go to the same file ({path})")]
    SameDestination {
        /// The shared path.
        path: PathBuf,
    },
    /// A relative path where only an absolute one means anything.
    #[error(
        "{path} is relative, and this command runs in the engine, whose working directory is not yours"
    )]
    RelativePath {
        /// The path as given.
        path: String,
    },
    /// The destination is inside the CA's own directory.
    #[error(
        "{path} is inside the CA directory; export somewhere else so the CA's own files are never replaced"
    )]
    InsideCaDir {
        /// The path as given.
        path: PathBuf,
    },
    /// The destination exists and may not be replaced.
    #[error("{path} already exists; teapot will not replace it")]
    Exists {
        /// The destination.
        path: PathBuf,
    },
    /// The destination is a symbolic link.
    #[error("{path} is a symbolic link; teapot does not write through links")]
    Symlink {
        /// The destination.
        path: PathBuf,
    },
    /// Writing the destination failed.
    #[error("cannot write {path}: {source}")]
    Write {
        /// The destination.
        path: PathBuf,
        /// What went wrong.
        source: io::Error,
    },
    /// The certificate could not be read or parsed.
    #[error("the CA certificate {path} cannot be read: {why}")]
    Unreadable {
        /// The certificate file.
        path: PathBuf,
        /// What is wrong with it.
        why: String,
    },
    /// The current certificate cannot be read, so the old root could not be
    /// identified for removal.
    #[error(
        "the current CA certificate cannot be read ({why}), so the root that clients trust could not be identified for removal"
    )]
    OldRootUnidentified {
        /// What is wrong with it.
        why: String,
    },
    /// A saved old certificate under that name holds another certificate.
    #[error("{path} exists and does not hold the certificate being replaced; nothing was replaced")]
    RetiredMismatch {
        /// The saved file.
        path: PathBuf,
    },
    /// Formatting or serializing failed (a bug).
    #[error("internal error: {0}")]
    Internal(String),
}

impl Failure for CaCommandError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::KeyDestinationRequired
            | Self::KeyOutWithoutKey
            | Self::SameDestination { .. }
            | Self::RelativePath { .. }
            | Self::InsideCaDir { .. }
            | Self::Exists { .. }
            | Self::Symlink { .. }
            | Self::OldRootUnidentified { .. }
            | Self::RetiredMismatch { .. } => ErrorClass::Usage,
            _ => ErrorClass::System,
        }
    }

    fn reason(&self) -> &'static str {
        match self {
            Self::Location(_) => "ca-location",
            Self::Missing { .. } => "ca-missing",
            Self::Ca(_) => "ca-unusable",
            Self::KeyDestinationRequired => "key-destination-required",
            Self::KeyOutWithoutKey => "key-out-without-key",
            Self::SameDestination { .. } => "same-destination",
            Self::RelativePath { .. } => "relative-path",
            Self::InsideCaDir { .. } => "destination-in-ca-dir",
            Self::Exists { .. } => "destination-exists",
            Self::Symlink { .. } => "destination-is-symlink",
            Self::Write { .. } => "export-write-failed",
            Self::Unreadable { .. } => "ca-unreadable",
            Self::OldRootUnidentified { .. } => "old-root-unidentified",
            Self::RetiredMismatch { .. } => "retired-file-mismatch",
            Self::Internal(_) => "internal",
        }
    }

    fn fix(&self) -> Option<CommandLine> {
        match self {
            Self::Location(_) => Some(CommandLine::fixed("set HOME or XDG_DATA_HOME")),
            Self::Missing { .. } | Self::Unreadable { .. } => {
                Some(CommandLine::fixed("teapot ca regenerate"))
            }
            Self::OldRootUnidentified { .. } => {
                Some(CommandLine::fixed("teapot ca regenerate --yes --force"))
            }
            Self::KeyDestinationRequired => Some(CommandLine::fixed(
                "teapot ca export --with-key --key-out ./teapot-ca.key",
            )),
            Self::KeyOutWithoutKey => Some(CommandLine::fixed(
                "teapot ca export --with-key --key-out PATH",
            )),
            Self::Exists { .. } => {
                Some(CommandLine::fixed("choose a path that does not exist yet"))
            }
            Self::RelativePath { path } => Some(CommandLine::with_classed(
                "use an absolute path for {}",
                &[(ArgClass::Filter, path)],
            )),
            _ => None,
        }
    }
}

// ---- Certificate facts ---------------------------------------------------

/// What `show`, `install`, `export` and `regenerate` say about a certificate.
struct CertFacts {
    subject: String,
    serial: String,
    fingerprint: String,
    key_type: KeyType,
    spki: String,
    spki_pin: String,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
}

/// `AB:CD:..` for `bytes`.
fn colon_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (i, byte) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        let _ = write!(out, "{byte:02X}");
    }
    out
}

fn fingerprint(der: &[u8]) -> String {
    colon_hex(&Sha256::digest(der))
}

impl CertFacts {
    fn from_der(path: &Path, der: &[u8]) -> Result<Self, CaCommandError> {
        let unreadable = |why: &str| CaCommandError::Unreadable {
            path: path.to_owned(),
            why: why.to_owned(),
        };
        let (rest, x509) = x509_parser::parse_x509_certificate(der)
            .map_err(|_| unreadable("not an X.509 certificate"))?;
        if !rest.is_empty() {
            return Err(unreadable("trailing bytes after the certificate"));
        }
        let validity = x509.validity();
        let at = |t: x509_parser::time::ASN1Time| {
            OffsetDateTime::from_unix_timestamp(t.timestamp())
                .map_err(|_| unreadable("a validity date is out of range"))
        };
        let spki = Sha256::digest(x509.public_key().raw);
        Ok(Self {
            subject: x509.subject().to_string(),
            serial: x509.raw_serial_as_string(),
            fingerprint: fingerprint(der),
            key_type: KeyType::of(&x509),
            spki: colon_hex(&spki),
            spki_pin: STANDARD.encode(spki),
            not_before: at(validity.not_before)?,
            not_after: at(validity.not_after)?,
        })
    }

    fn summary(&self) -> Result<CaSummary, CaCommandError> {
        Ok(CaSummary {
            fingerprint_sha256: self.fingerprint.clone(),
            not_after: rfc3339(self.not_after)?,
        })
    }
}

fn rfc3339(at: OffsetDateTime) -> Result<String, CaCommandError> {
    at.format(&Rfc3339)
        .map_err(|e| CaCommandError::Internal(e.to_string()))
}

/// Reads a CA file for `show`: no symbolic links, bounded size.
fn read_public(path: &Path) -> Result<Vec<u8>, CaCommandError> {
    let unreadable = |why: String| CaCommandError::Unreadable {
        path: path.to_owned(),
        why,
    };
    let meta = fs::symlink_metadata(path).map_err(|e| unreadable(e.to_string()))?;
    if !meta.is_file() {
        return Err(unreadable("not a regular file".to_owned()));
    }
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| unreadable(e.to_string()))?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(unreadable("too large".to_owned()));
    }
    Ok(bytes)
}

/// The certificate in the store's certificate file, without the checks
/// `CaStore::load` makes (`show` reports on a CA that fails them).
fn lenient_facts(store: &CaStore) -> Result<CertFacts, CaCommandError> {
    let path = store.cert_path();
    let bytes = read_public(&path)?;
    let (_, pem) =
        x509_parser::pem::parse_x509_pem(&bytes).map_err(|_| CaCommandError::Unreadable {
            path: path.clone(),
            why: "not a PEM certificate".to_owned(),
        })?;
    CertFacts::from_der(&path, &pem.contents)
}

fn is_missing(store: &CaStore) -> bool {
    let absent =
        |p: PathBuf| fs::symlink_metadata(p).is_err_and(|e| e.kind() == io::ErrorKind::NotFound);
    absent(store.cert_path()) && absent(store.key_path())
}

/// Loads the CA with all of the store's checks, or says there is none.
fn load(store: &CaStore) -> Result<CertificateAuthority, CaCommandError> {
    if is_missing(store) {
        return Err(CaCommandError::Missing {
            dir: store.dir().to_owned(),
        });
    }
    Ok(store.load()?)
}

// ---- ca show -------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Directory,
    Key,
    Certificate,
}

impl Role {
    const fn name(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::Key => "key",
            Self::Certificate => "certificate",
        }
    }

    /// Mode bits that make the file unsafe.
    const fn forbidden(self) -> u32 {
        match self {
            Self::Directory | Self::Key => 0o077,
            Self::Certificate => 0o022,
        }
    }

    const fn wanted(self) -> u32 {
        match self {
            Self::Directory => DIR_MODE,
            Self::Key => KEY_MODE,
            Self::Certificate => CERT_MODE,
        }
    }
}

fn check_file(role: Role, path: &Path, uid: u32) -> CaFile {
    let mut file = CaFile {
        role: role.name().to_owned(),
        path: path.display().to_string(),
        exists: false,
        mode: String::new(),
        owner_is_you: false,
        symlink: false,
        safe: false,
        problem: None,
    };
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) => {
            file.problem = Some(if e.kind() == io::ErrorKind::NotFound {
                "missing; run `teapot ca regenerate`".to_owned()
            } else {
                format!("cannot be inspected: {e}")
            });
            return file;
        }
    };
    file.exists = true;
    let mode = meta.permissions().mode() & 0o7777;
    file.mode = format!("{mode:04o}");
    file.owner_is_you = meta.uid() == uid;
    file.symlink = meta.file_type().is_symlink();
    let right_type = if role == Role::Directory {
        meta.is_dir()
    } else {
        meta.is_file()
    };
    let wanted = role.wanted();
    let path_text = path.display();
    file.problem = if file.symlink {
        Some("is a symbolic link; teapot does not follow links for its CA".to_owned())
    } else if !right_type {
        Some("is not the kind of file teapot expects".to_owned())
    } else if !file.owner_is_you {
        Some(format!(
            "belongs to uid {}, not you; remove it and run `teapot ca regenerate`",
            meta.uid()
        ))
    } else if mode & role.forbidden() != 0 {
        Some(format!(
            "mode {mode:04o} is too open; run `chmod {wanted:o} {path_text}`"
        ))
    } else {
        None
    };
    file.safe = file.problem.is_none();
    file
}

fn show(host: &impl CaHost) -> Result<Reply<CaInfo>, CommandError> {
    let store = host.ca_store()?;
    if is_missing(&store) {
        return Err(CaCommandError::Missing {
            dir: store.dir().to_owned(),
        }
        .into());
    }
    let facts = lenient_facts(&store)?;
    let uid = rustix::process::getuid().as_raw();
    let files = vec![
        check_file(Role::Directory, store.dir(), uid),
        check_file(Role::Key, &store.key_path(), uid),
        check_file(Role::Certificate, &store.cert_path(), uid),
    ];
    let loaded = store.load();
    let now = host.clock().now_utc();
    let safe = files.iter().all(|f| f.safe);
    let info = CaInfo {
        subject: facts.subject.clone(),
        serial: facts.serial.clone(),
        fingerprint_sha256: facts.fingerprint.clone(),
        key_type: facts.key_type.name(),
        spki_sha256: facts.spki.clone(),
        spki_pin: facts.spki_pin.clone(),
        not_before: rfc3339(facts.not_before)?,
        not_after: rfc3339(facts.not_after)?,
        expired: now > facts.not_after,
        days_remaining: (facts.not_after - now).whole_days(),
        usable: loaded.is_ok(),
        problem: loaded.err().map(|e| e.to_string()),
        safe,
        directory: store.dir().display().to_string(),
        certificate_path: store.cert_path().display().to_string(),
        key_path: store.key_path().display().to_string(),
        files,
    };
    let mut reply = Reply::new(info);
    if facts.key_type == KeyType::EcdsaP256 {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "p256-root",
            format!("The root's key is ECDSA P-256. {P256_ROOT_NOTE}"),
        ));
    }
    if !safe || reply.value.expired || !reply.value.usable {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "ca-needs-attention",
            "the CA is unsafe, unusable or expired; see `problem` and `files`, or replace it",
        ));
        reply = reply.next("teapot ca regenerate --dry-run");
    } else {
        reply = reply.next("teapot ca install");
    }
    Ok(reply)
}

// ---- ca export -----------------------------------------------------------

/// Resolves a path argument and refuses the CA's own directory.
fn destination(
    host: &impl CaHost,
    store: &CaStore,
    given: &str,
) -> Result<PathBuf, CaCommandError> {
    let path = PathBuf::from(given);
    if path.is_relative() && !host.relative_paths_ok() {
        return Err(CaCommandError::RelativePath {
            path: given.to_owned(),
        });
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let (Ok(parent), Ok(ca_dir)) = (fs::canonicalize(parent), fs::canonicalize(store.dir()))
        && parent == ca_dir
    {
        return Err(CaCommandError::InsideCaDir { path });
    }
    Ok(path)
}

fn write_error(path: &Path) -> impl FnOnce(io::Error) -> CaCommandError + '_ {
    move |source| CaCommandError::Write {
        path: path.to_owned(),
        source,
    }
}

/// Writes the public certificate: replaces a regular file, never a link.
fn write_certificate(path: &Path, bytes: &[u8]) -> Result<(), CaCommandError> {
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(CaCommandError::Symlink {
            path: path.to_owned(),
        });
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(CERT_MODE)
        .open(path)
        .map_err(write_error(path))?;
    file.write_all(bytes).map_err(write_error(path))?;
    file.sync_all().map_err(write_error(path))
}

/// Writes the private key to a file created now, mode 0600 from the start, and
/// refuses if the path exists (`create_new` is `O_EXCL`, which also refuses a
/// symbolic link). A partial file is removed.
fn write_key(path: &Path, pem: &str) -> Result<(), CaCommandError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(KEY_MODE)
        .open(path)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                CaCommandError::Exists {
                    path: path.to_owned(),
                }
            } else {
                write_error(path)(e)
            }
        })?;
    let written = file
        .write_all(pem.as_bytes())
        .and_then(|()| file.sync_all());
    if let Err(source) = written {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(CaCommandError::Write {
            path: path.to_owned(),
            source,
        });
    }
    Ok(())
}

fn export(host: &impl CaHost, args: &CaExportArgs) -> Result<Reply<CaExported>, CommandError> {
    match (args.with_key, &args.key_out) {
        (true, None) => return Err(CaCommandError::KeyDestinationRequired.into()),
        (false, Some(_)) => return Err(CaCommandError::KeyOutWithoutKey.into()),
        _ => {}
    }
    let store = host.ca_store()?;
    let out = args
        .out
        .as_deref()
        .map(|p| destination(host, &store, p))
        .transpose()?;
    let key_out = args
        .key_out
        .as_deref()
        .map(|p| destination(host, &store, p))
        .transpose()?;
    if let (Some(a), Some(b)) = (&out, &key_out)
        && a == b
    {
        return Err(CaCommandError::SameDestination { path: a.clone() }.into());
    }
    let ca = load(&store)?;
    let der = ca.cert_der().as_ref();
    let mut exported = CaExported {
        format: if args.der { "der" } else { "pem" }.to_owned(),
        fingerprint_sha256: fingerprint(der),
        certificate_path: None,
        pem: None,
        der_base64: None,
        key: None,
    };
    let body: &[u8] = if args.der {
        der
    } else {
        ca.cert_pem().as_bytes()
    };
    if let Some(path) = &out {
        write_certificate(path, body)?;
        exported.certificate_path = Some(path.display().to_string());
    } else if args.der {
        exported.der_base64 = Some(STANDARD.encode(der));
    } else {
        exported.pem = Some(ca.cert_pem().to_owned());
    }
    let mut reply = Reply::new(exported);
    if let Some(path) = &key_out {
        let key = ca.private_key_pem();
        write_key(path, key.expose())?;
        reply.value.key = Some(ExportedKey {
            path: path.display().to_string(),
            mode: format!("{KEY_MODE:04o}"),
            bytes: key.expose().len(),
        });
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "ca-key-exported",
            format!(
                "{} holds the CA private key: anyone with it can intercept your TLS wherever the root is trusted. Delete it when you are done, and run `teapot ca regenerate` if it may have leaked",
                path.display()
            ),
        ));
    } else {
        reply = reply.next("teapot ca install");
    }
    Ok(reply)
}

// ---- ca install ----------------------------------------------------------

/// Said with every set of install steps: the risk of the trust, and the way out.
const TRUST_WARNING: &str = "Anyone who holds the teapot CA private key can forge TLS certificates for every site, wherever this root is trusted. Install it only where you need it, keep the teapot data directory private, and remove the root when you are done (each target lists its removal commands, which act only on this exact certificate: Linux and NSS stores are matched by full SHA-256, macOS by the certificate's exact SHA-1 hash, and Windows is manual; `teapot ca removal` prints them for every platform). `teapot browser` needs no install: it trusts the CA by key pin in a throwaway profile.";

/// Said with `ca regenerate`: a new root does not revoke the old one.
const REGENERATE_WARNING: &str = "Regenerating does NOT revoke the old root. It stays trusted in every browser, device and system store where it was installed until you run the removal steps below, and anyone with a copy of the old private key can still forge certificates there. Remove the old root from every store, on every machine and device that trusted it, then check that it is gone. `teapot ca removal --certificate <retired file>` prints these steps again.";

/// Names an older teapot used in NSS databases, besides the current one.
const LEGACY_NICKNAMES: [&str; 2] = ["teapot interception root", "teapot"];

/// The identity of one root certificate, in the forms the trust stores use.
struct Root {
    /// The NSS nickname: carries the start of the SHA-256 fingerprint.
    nick: String,
    /// The first 16 hex digits of the SHA-256 fingerprint, lower case.
    fp16: String,
    /// The SHA-256 fingerprint, colon-separated upper-case hex (OpenSSL form).
    sha256: String,
    /// The SHA-1 hash, upper-case hex (what macOS `security` and Windows
    /// `certutil` take).
    sha1: String,
}

impl Root {
    fn from_der(der: &[u8]) -> Self {
        let digest = Sha256::digest(der);
        let mut fp16 = String::new();
        for byte in digest.iter().take(8) {
            let _ = write!(fp16, "{byte:02x}");
        }
        let mut sha1 = String::new();
        for byte in sha1::Sha1::digest(der) {
            let _ = write!(sha1, "{byte:02X}");
        }
        Self {
            nick: format!("{NSS_NICKNAME} {fp16}"),
            sha256: colon_hex(&digest),
            fp16,
            sha1,
        }
    }
}

/// One target on install: what it covers and its commands.
struct Step {
    name: &'static str,
    covers: &'static str,
    scope: &'static str,
    commands: Vec<String>,
}

/// Where Firefox keeps profiles with a `cert9.db`: native, Snap and Flatpak.
/// One list for install, removal and the forced-regeneration listing.
const FIREFOX_PROFILE_GLOBS: &str = "\"$HOME\"/.mozilla/firefox/*/cert9.db \"$HOME\"/snap/firefox/common/.mozilla/firefox/*/cert9.db \"$HOME\"/.var/app/org.mozilla.firefox/.mozilla/firefox/*/cert9.db";

fn debian_file(root: &Root) -> String {
    format!(
        "/usr/local/share/ca-certificates/teapot-ca-{}.crt",
        root.fp16
    )
}

fn fedora_file(root: &Root) -> String {
    format!(
        "/etc/pki/ca-trust/source/anchors/teapot-ca-{}.pem",
        root.fp16
    )
}

fn linux_steps(cert: &str, root: &Root) -> Vec<Step> {
    let nssdb = teapot_core::shell::literals::NSSDB;
    let chromium = vec![
        r#"mkdir -p "$HOME/.pki/nssdb""#.to_owned(),
        format!("[ -f {nssdb}/cert9.db ] || certutil -d sql:{nssdb} -N --empty-password"),
        removal::pinned(
            cert,
            root,
            &removal::nss_install(nssdb, &root.nick, removal::SRC, root),
        ),
    ];
    let firefox = vec![removal::pinned(
        cert,
        root,
        &removal::firefox_install(removal::SRC, root),
    )];
    vec![
        Step {
            name: "chromium",
            covers: "Chromium, Chrome, Edge and Brave on Linux (shared NSS database; certutil is in nss-tools or libnss3-tools); restart the browser",
            scope: "user",
            commands: chromium,
        },
        Step {
            name: "firefox",
            covers: "the Firefox profiles with a certificate database in the native, Snap and Flatpak locations; restart Firefox. Firefox Settings can also import a root; remove that one in Settings",
            scope: "user",
            commands: firefox,
        },
        Step {
            name: "system-arch",
            covers: "the system bundle on Arch Linux and derivatives (curl, wget, Python, Go, most tools)",
            scope: "system",
            commands: vec![removal::arch_install(cert, root)],
        },
        Step {
            name: "system-debian",
            covers: "the system bundle on Debian, Ubuntu and derivatives",
            scope: "system",
            commands: vec![
                removal::pinned(
                    cert,
                    root,
                    &removal::file_install(removal::SRC, &debian_file(root), root),
                ),
                "sudo update-ca-certificates".to_owned(),
            ],
        },
        Step {
            name: "system-fedora",
            covers: "the system bundle on Fedora, RHEL and derivatives",
            scope: "system",
            commands: vec![
                removal::pinned(
                    cert,
                    root,
                    &removal::file_install(removal::SRC, &fedora_file(root), root),
                ),
                "sudo update-ca-trust".to_owned(),
                removal::fedora_bundle_check(root, "installed in", "FAILED: not in"),
            ],
        },
    ]
}

fn macos_steps(cert: &str, root: &Root) -> Vec<Step> {
    let login = "\"$HOME/Library/Keychains/login.keychain-db\"";
    let system = "/Library/Keychains/System.keychain";
    vec![
        Step {
            name: "login-keychain",
            covers: "Safari and Chrome for your account (Firefox: set security.enterprise_roots.enabled to true in about:config); macOS asks for your password",
            scope: "user",
            commands: vec![removal::mac_install(
                cert,
                root,
                &format!("security add-trusted-cert -r trustRoot -k {login}"),
                login,
            )],
        },
        Step {
            name: "system-keychain",
            covers: "every account on this Mac",
            scope: "system",
            commands: vec![removal::mac_install(
                cert,
                root,
                &format!("sudo security add-trusted-cert -d -r trustRoot -k {system}"),
                system,
            )],
        },
    ]
}

/// The steps for `platform`.
fn steps_for(platform: Platform, cert: &str, root: &Root) -> (&'static str, Vec<Step>) {
    let platform = match platform {
        Platform::Auto if cfg!(target_os = "macos") => Platform::Macos,
        Platform::Auto => Platform::Linux,
        chosen => chosen,
    };
    match platform {
        Platform::Macos => ("macos", macos_steps(cert, root)),
        Platform::Linux | Platform::Auto => ("linux", linux_steps(cert, root)),
    }
}

fn install(
    host: &impl CaHost,
    args: &CaInstallArgs,
) -> Result<Reply<CaInstructions>, CommandError> {
    let store = host.ca_store()?;
    let ca = load(&store)?;
    let cert_path = store.cert_path();
    let cert = teapot_api::shell::word(&cert_path.to_string_lossy());
    let root = Root::from_der(ca.cert_der().as_ref());
    let (name, steps) = steps_for(args.platform, &cert, &root);
    let removal = removal_groups(&cert, &root);
    let group = removal
        .iter()
        .find(|group| group.platform == name)
        .map_or(&[][..], |group| group.targets.as_slice());
    let targets = steps
        .into_iter()
        .map(|step| InstallTarget {
            removal: group
                .iter()
                .find(|target| target.name == step.name)
                .map_or_else(Vec::new, |target| target.commands.clone()),
            name: step.name.to_owned(),
            covers: step.covers.to_owned(),
            scope: step.scope.to_owned(),
            commands: step.commands,
        })
        .collect();
    let instructions = CaInstructions {
        platform: name.to_owned(),
        certificate_path: cert_path.display().to_string(),
        fingerprint_sha256: fingerprint(ca.cert_der().as_ref()),
        warning: TRUST_WARNING.to_owned(),
        performed: false,
        targets,
    };
    Ok(Reply::new(instructions)
        .advise(Advice::new(AdviceLevel::Warn, "trust-risk", TRUST_WARNING))
        .advise(Advice::new(
            AdviceLevel::Info,
            "nothing-changed",
            "teapot ran none of these commands; run the ones you want, user level first",
        ))
        .next("teapot ca show"))
}

mod removal;
use removal::removal_groups;

// ---- ca removal ----------------------------------------------------------

fn removal(
    host: &impl CaHost,
    args: &CaRemovalArgs,
) -> Result<Reply<CaRemovalSteps>, CommandError> {
    let path = match &args.certificate {
        Some(given) => {
            let path = PathBuf::from(given);
            if path.is_relative() && !host.relative_paths_ok() {
                return Err(CaCommandError::RelativePath {
                    path: given.clone(),
                }
                .into());
            }
            path
        }
        None => host.ca_store()?.cert_path(),
    };
    let bytes = read_public(&path)?;
    let der = parse_single_certificate(&bytes).map_err(|why| CaCommandError::Unreadable {
        path: path.clone(),
        why,
    })?;
    CertFacts::from_der(&path, &der)?;
    let root = Root::from_der(&der);
    let cert = teapot_api::shell::word(&path.to_string_lossy());
    let steps = CaRemovalSteps {
        certificate_path: path.display().to_string(),
        fingerprint_sha256: fingerprint(&der),
        warning: REGENERATE_WARNING.to_owned(),
        performed: false,
        removal: removal_groups(&cert, &root),
    };
    Ok(Reply::new(steps)
        .advise(Advice::new(
            AdviceLevel::Info,
            "nothing-changed",
            "teapot ran none of these commands; run them on each machine where the root was installed, and read each result line",
        ))
        .next("teapot ca show"))
}

// ---- ca regenerate -------------------------------------------------------

const CONSEQUENCE: &str = "every browser profile, device and tool must trust the new root before it trusts teapot's new certificates; the old key is deleted here, but the old root stays trusted wherever it was installed (and a copy of the old key still works there) until you remove it";

/// The certificate about to be replaced.
struct Outgoing {
    /// The certificate.
    der: Vec<u8>,
}

/// Exactly one certificate: one PEM object (or one DER certificate) and
/// nothing after it but whitespace. A bundle, a second object or trailing
/// bytes are refused, so a file is never taken for the identity of a root it
/// merely starts with.
fn parse_single_certificate(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.windows(10).any(|w| w == b"-----BEGIN") {
        let (rest, pem) = x509_parser::pem::parse_x509_pem(bytes)
            .map_err(|_| "not a PEM certificate".to_owned())?;
        if pem.label != "CERTIFICATE" {
            return Err(format!("a PEM {} object, not a certificate", pem.label));
        }
        if !rest.iter().all(u8::is_ascii_whitespace) {
            return Err("more than one object, or bytes after the certificate".to_owned());
        }
        Ok(pem.contents)
    } else {
        let (rest, _) = x509_parser::parse_x509_certificate(bytes)
            .map_err(|_| "not a certificate".to_owned())?;
        if !rest.is_empty() {
            return Err("bytes after the certificate".to_owned());
        }
        Ok(bytes.to_vec())
    }
}

/// The canonical PEM text of one certificate: 64-column base64 under the
/// `CERTIFICATE` label.
fn canonical_pem(der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(line));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// The current certificate, `Ok(None)` when the CA does not exist at all (a
/// first `regenerate` creates it), or why the old root cannot be identified.
fn outgoing(store: &CaStore) -> Result<Option<Outgoing>, String> {
    if is_missing(store) {
        return Ok(None);
    }
    let path = store.cert_path();
    let bytes = read_public(&path).map_err(|e| e.to_string())?;
    let der =
        parse_single_certificate(&bytes).map_err(|why| format!("{}: {why}", path.display()))?;
    CertFacts::from_der(&path, &der).map_err(|e| e.to_string())?;
    Ok(Some(Outgoing { der }))
}

fn regenerate(
    host: &impl CaHost,
    args: &CaRegenerateArgs,
) -> Result<Reply<CaRegenerated>, CommandError> {
    let store = host.ca_store()?;
    let old = outgoing(&store);
    if let (Err(why), false) = (&old, args.force) {
        return Err(CaCommandError::OldRootUnidentified { why: why.clone() }.into());
    }
    let previous = lenient_facts(&store).and_then(|facts| facts.summary()).ok();
    if args.dry_run {
        let result = CaRegenerated {
            dry_run: true,
            previous,
            current: None,
            engine_updated: false,
            consequence: CONSEQUENCE.to_owned(),
            warning: REGENERATE_WARNING.to_owned(),
            retired_certificate: None,
            old_root: None,
            removal: Vec::new(),
        };
        return Ok(Reply::new(result).next("teapot ca regenerate --yes"));
    }
    // Keep the old certificate's identity before the files are replaced: the
    // removal steps must name the old fingerprint, not the new certificate.
    let retired = match &old {
        Ok(Some(outgoing)) => Some(retire(&store, outgoing)?),
        _ => None,
    };
    let now = host.clock().now_utc();
    let ca = store
        .regenerate(
            &host.subject(),
            &RingKeys::production_root(),
            &OsRandom,
            now,
        )
        .map_err(CaCommandError::from)?;
    let current = CertFacts::from_der(&store.cert_path(), ca.cert_der().as_ref())?.summary()?;
    let engine_updated = host.adopt(&Arc::new(ca));
    let mut warning = REGENERATE_WARNING.to_owned();
    let removal = match (&retired, &old) {
        (Some((path, root)), _) => {
            removal_groups(&teapot_api::shell::word(&path.to_string_lossy()), root)
        }
        (None, Err(why)) => {
            let _ = write!(
                warning,
                " The old root could not be identified ({why}), so its cleanup cannot be generated or verified, and no commands are printed. If you still have the old certificate (from a device, a backup or a browser export), run `teapot ca removal --certificate <file>` on it. Otherwise remove every root named teapot by hand in each store, on every machine and device that trusted it."
            );
            Vec::new()
        }
        (None, Ok(_)) => Vec::new(),
    };
    let result = CaRegenerated {
        dry_run: false,
        previous,
        current: Some(current),
        engine_updated,
        consequence: CONSEQUENCE.to_owned(),
        warning: warning.clone(),
        retired_certificate: retired.as_ref().map(|(path, _)| path.display().to_string()),
        old_root: old.is_err().then(|| "unidentified".to_owned()),
        removal,
    };
    Ok(Reply::new(result)
        .advise(Advice::new(
            AdviceLevel::Warn,
            "old-root-still-trusted",
            &warning,
        ))
        .advise(Advice::new(
            AdviceLevel::Warn,
            "ca-replaced",
            "trust the new root wherever the old one was trusted",
        ))
        .next("teapot ca install"))
}

/// Saves the public certificate about to be replaced as
/// `<ca dir>/retired/<sha256>.pem` (never the key). A file already there must
/// hold the same certificate, or nothing is replaced. The write is atomic.
fn retire(store: &CaStore, old: &Outgoing) -> Result<(PathBuf, Root), CaCommandError> {
    let mut name = String::new();
    for byte in Sha256::digest(&old.der) {
        let _ = write!(name, "{byte:02x}");
    }
    let dir = store.dir().join("retired");
    let path = dir.join(format!("{name}.pem"));
    let failed = |e: io::Error| CaCommandError::Unreadable {
        path: path.clone(),
        why: format!("cannot save the old certificate before replacing it: {e}"),
    };
    fs::DirBuilder::new()
        .recursive(true)
        .mode(DIR_MODE)
        .create(&dir)
        .map_err(failed)?;
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            // The same single certificate, compared on its DER.
            let same = read_public(&path).is_ok_and(|bytes| {
                parse_single_certificate(&bytes).is_ok_and(|der| der == old.der)
            });
            if !same {
                return Err(CaCommandError::RetiredMismatch { path });
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let tmp = dir.join(format!(".{name}.tmp"));
            match fs::remove_file(&tmp) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(failed(e)),
            }
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(CERT_MODE)
                .open(&tmp)
                .map_err(failed)?;
            file.write_all(canonical_pem(&old.der).as_bytes())
                .map_err(failed)?;
            file.sync_all().map_err(failed)?;
            drop(file);
            fs::rename(&tmp, &path).map_err(failed)?;
            File::open(&dir)
                .and_then(|d| d.sync_all())
                .map_err(failed)?;
        }
        Err(e) => return Err(failed(e)),
    }
    Ok((path, Root::from_der(&old.der)))
}

// ---- Handlers ------------------------------------------------------------

/// Implements the four `ca` handlers for a context type that implements
/// [`CaHost`]. The orphan rule needs a concrete local type, so each context
/// invokes this once.
macro_rules! ca_handlers {
    ($ctx:ty) => {
        impl ::teapot_api::registry::Handler<$ctx> for ::teapot_api::commands::ca::CaShow {
            fn run(
                ctx: &$ctx,
                _args: ::teapot_api::registry::NoArgs,
            ) -> impl ::std::future::Future<
                Output = Result<
                    ::teapot_api::registry::Reply<::teapot_api::commands::ca::CaInfo>,
                    ::teapot_api::registry::CommandError,
                >,
            > + Send {
                $crate::commands::ca::run_show(ctx)
            }
        }

        impl ::teapot_api::registry::Handler<$ctx> for ::teapot_api::commands::ca::CaExport {
            fn run(
                ctx: &$ctx,
                args: ::teapot_api::commands::ca::CaExportArgs,
            ) -> impl ::std::future::Future<
                Output = Result<
                    ::teapot_api::registry::Reply<::teapot_api::commands::ca::CaExported>,
                    ::teapot_api::registry::CommandError,
                >,
            > + Send {
                $crate::commands::ca::run_export(ctx, &args)
            }
        }

        impl ::teapot_api::registry::Handler<$ctx> for ::teapot_api::commands::ca::CaInstall {
            fn run(
                ctx: &$ctx,
                args: ::teapot_api::commands::ca::CaInstallArgs,
            ) -> impl ::std::future::Future<
                Output = Result<
                    ::teapot_api::registry::Reply<::teapot_api::commands::ca::CaInstructions>,
                    ::teapot_api::registry::CommandError,
                >,
            > + Send {
                $crate::commands::ca::run_install(ctx, &args)
            }
        }

        impl ::teapot_api::registry::Handler<$ctx> for ::teapot_api::commands::ca::CaRemoval {
            fn run(
                ctx: &$ctx,
                args: ::teapot_api::commands::ca::CaRemovalArgs,
            ) -> impl ::std::future::Future<
                Output = Result<
                    ::teapot_api::registry::Reply<::teapot_api::commands::ca::CaRemovalSteps>,
                    ::teapot_api::registry::CommandError,
                >,
            > + Send {
                $crate::commands::ca::run_removal(ctx, &args)
            }
        }

        impl ::teapot_api::registry::Handler<$ctx> for ::teapot_api::commands::ca::CaRegenerate {
            fn run(
                ctx: &$ctx,
                args: ::teapot_api::commands::ca::CaRegenerateArgs,
            ) -> impl ::std::future::Future<
                Output = Result<
                    ::teapot_api::registry::Reply<::teapot_api::commands::ca::CaRegenerated>,
                    ::teapot_api::registry::CommandError,
                >,
            > + Send {
                $crate::commands::ca::run_regenerate(ctx, &args)
            }
        }
    };
}
#[allow(
    unused_imports,
    reason = "the engine context (bn-1kw) and the tests invoke it"
)]
pub(crate) use ca_handlers;

ca_handlers!(Offline);

/// The `ca show` handler body, for [`ca_handlers!`].
#[doc(hidden)]
pub fn run_show(host: &impl CaHost) -> Ready<Result<Reply<CaInfo>, CommandError>> {
    ready(show(host))
}

/// The `ca export` handler body, for [`ca_handlers!`].
#[doc(hidden)]
pub fn run_export(
    host: &impl CaHost,
    args: &CaExportArgs,
) -> Ready<Result<Reply<CaExported>, CommandError>> {
    ready(export(host, args))
}

/// The `ca install` handler body, for [`ca_handlers!`].
#[doc(hidden)]
pub fn run_install(
    host: &impl CaHost,
    args: &CaInstallArgs,
) -> Ready<Result<Reply<CaInstructions>, CommandError>> {
    ready(install(host, args))
}

/// The `ca removal` handler body, for [`ca_handlers!`].
#[doc(hidden)]
pub fn run_removal(
    host: &impl CaHost,
    args: &CaRemovalArgs,
) -> Ready<Result<Reply<CaRemovalSteps>, CommandError>> {
    ready(removal(host, args))
}

/// The `ca regenerate` handler body, for [`ca_handlers!`].
#[doc(hidden)]
pub fn run_regenerate(
    host: &impl CaHost,
    args: &CaRegenerateArgs,
) -> Ready<Result<Reply<CaRegenerated>, CommandError>> {
    ready(regenerate(host, args))
}

#[cfg(test)]
mod tests;
