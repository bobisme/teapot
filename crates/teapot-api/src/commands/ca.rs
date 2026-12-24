//! `ca show|export|install|regenerate` arguments and results.
//!
//! The CA is the per-install root teapot signs interception certificates with
//! (plan 6.3). Whoever holds its key can intercept the user's TLS wherever the
//! root is trusted (plan 13), so:
//!
//! - `ca show` and `ca install` never touch the key. `ca install` prints the
//!   steps for each platform and performs none of them: they change user or
//!   system trust configuration, which is the person's act.
//! - `ca export` gives out the public certificate. With `--with-key` it is
//!   destructive level 3 (a typed confirmation at a terminal that no flag
//!   skips) and writes the key only to a new file created mode 0600.
//! - `ca regenerate` replaces the root. Every browser profile and device that
//!   trusted the old one stops working, so it is level 2 (`--yes` when not
//!   interactive) and supports `--dry-run`.
//!
//! Owner: bn-p77.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{
    ArgHint, Command, CommandSpec, Destructive, Example, NoArgs, PathForm, ValueHint,
};

// ---- ca show -------------------------------------------------------------

/// One file or directory of the CA and whether its mode and owner are safe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts about one file, reported as a JSON record"
)]
pub struct CaFile {
    /// What it is: `directory`, `key` or `certificate`.
    pub role: String,
    /// Where it is.
    pub path: String,
    /// Whether it exists.
    pub exists: bool,
    /// Its permission bits in octal, such as `0600`; empty when missing.
    pub mode: String,
    /// Whether it belongs to the user running teapot.
    pub owner_is_you: bool,
    /// Whether it is a symbolic link (teapot refuses to follow one).
    pub symlink: bool,
    /// Whether mode, owner and type are what teapot requires.
    pub safe: bool,
    /// What is wrong, with the command that fixes it; absent when safe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// The CA as `ca show` reports it. The key is never part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CaInfo {
    /// The certificate's subject.
    pub subject: String,
    /// The certificate's serial number, hexadecimal.
    pub serial: String,
    /// SHA-256 of the certificate's DER, as colon-separated hexadecimal. This
    /// is what browsers and `openssl x509 -fingerprint -sha256` show.
    pub fingerprint_sha256: String,
    /// The root's key: `ecdsa-p384` (what teapot makes now), `ecdsa-p256` (what
    /// it made before), or for a root you put there yourself `ecdsa-p521`,
    /// `ed25519`, `rsa-<bits>` or `other`.
    pub key_type: String,
    /// SHA-256 of the public key's DER (`SubjectPublicKeyInfo`), as
    /// colon-separated hexadecimal.
    pub spki_sha256: String,
    /// The same hash in base64, the form of a `--spki-pin`.
    pub spki_pin: String,
    /// Start of validity, RFC 3339.
    pub not_before: String,
    /// End of validity, RFC 3339.
    pub not_after: String,
    /// Whether the certificate has expired.
    pub expired: bool,
    /// Whole days until it expires; negative once expired.
    pub days_remaining: i64,
    /// Whether teapot can load the CA (files present, safe, a matching pair).
    pub usable: bool,
    /// Why not, with the fix; absent when usable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// Whether every file passes its mode and owner check.
    pub safe: bool,
    /// The CA directory.
    pub directory: String,
    /// The certificate file.
    pub certificate_path: String,
    /// The key file (its location only).
    pub key_path: String,
    /// The directory and both files, with their modes and owners.
    pub files: Vec<CaFile>,
}

/// `teapot ca show`: the CA's subject, fingerprints, validity and files.
#[derive(Debug)]
pub struct CaShow;

impl Command for CaShow {
    type Args = NoArgs;
    type Output = CaInfo;
    const SPEC: CommandSpec = CommandSpec::new(
        "ca.show",
        "Show the CA: subject, fingerprints, validity and files",
        "ca",
    )
    .about(
        "Reports the interception root: subject, serial, key type, SHA-256 fingerprints of \
         the certificate and of its public key, validity, where its files are, and whether \
         their modes and owner are safe. It never reads out the key. It does not create \
         the CA: the engine does that on first start (`teapot proxy start`).",
    )
    .examples(&[
        Example::new("Show the CA", "teapot ca show"),
        Example::new("As JSON for a script", "teapot ca show --json"),
    ])
    .workflow(&[
        Example::new("Check the CA exists and is safe", "teapot ca show --json"),
        Example::new(
            "Trust it for an external client (teapot browser needs no install)",
            "teapot ca install",
        ),
    ]);
}

// ---- ca export -----------------------------------------------------------

/// Arguments of `teapot ca export`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct CaExportArgs {
    /// Write the certificate to this file; without it the certificate is in
    /// the result (`pem`, or `der-base64` with `--der`).
    #[serde(default)]
    pub out: Option<String>,
    /// Export DER instead of PEM. To get raw DER bytes, use `--out`.
    #[serde(default)]
    pub der: bool,
    /// Also export the private key. Level 3: needs a typed confirmation at a
    /// terminal that no flag skips, and `--key-out`.
    #[serde(default)]
    pub with_key: bool,
    /// With `--with-key`: the file to write the key to. It is created mode
    /// 0600 and the command refuses if it already exists. The key is never
    /// printed.
    #[serde(default)]
    pub key_out: Option<String>,
}

/// Where the key went.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExportedKey {
    /// The file the key was written to.
    pub path: String,
    /// Its mode, always `0600`.
    pub mode: String,
    /// Its size in bytes.
    pub bytes: usize,
}

/// What `ca export` did. It never contains the key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CaExported {
    /// `pem` or `der`.
    pub format: String,
    /// SHA-256 fingerprint of the certificate exported.
    pub fingerprint_sha256: String,
    /// The file the certificate was written to, if `--out` was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_path: Option<String>,
    /// The PEM certificate, when no `--out` was given and PEM was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pem: Option<String>,
    /// The DER certificate in base64, when no `--out` was given and `--der`
    /// was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub der_base64: Option<String>,
    /// The key file, when `--with-key` was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<ExportedKey>,
}

/// `teapot ca export`: the CA certificate, and with `--with-key` its key.
#[derive(Debug)]
pub struct CaExport;

impl Command for CaExport {
    type Args = CaExportArgs;
    type Output = CaExported;
    const SPEC: CommandSpec = CommandSpec::new(
        "ca.export",
        "Export the CA certificate (and, level 3, its key)",
        "export",
    )
    .about(
        "Exports the public CA certificate as PEM (default) or DER, to a file or in the \
         result. `--with-key` also exports the PRIVATE KEY, which lets its holder \
         intercept your TLS wherever the root is trusted: it is a level 3 operation. A \
         person must type the confirmation at a terminal; no flag skips it, and a script \
         or agent is refused (exit 4). The key goes only to the file named by \
         `--key-out`, created mode 0600; the command refuses if that file exists. The \
         key is never printed or put in the result or the audit log. The attempt is \
         audited.",
    )
    .destructive(Destructive::HumanOnly)
    .args(&[
        ArgHint::positional("out")
            .value_name("PATH")
            .hint(ValueHint::FilePath)
            .path(PathForm::File),
        ArgHint::flag("key_out")
            .value_name("PATH")
            .hint(ValueHint::FilePath)
            .path(PathForm::File),
    ])
    .examples(&[
        Example::new("Print the certificate", "teapot ca export"),
        Example::new("Write it to a file", "teapot ca export ./teapot-ca.pem"),
        Example::new("DER, for tools that want it", "teapot ca export ./teapot-ca.der --der"),
        Example::new(
            "Export the key too (a person, at a terminal)",
            "teapot ca export ./teapot-ca.pem --with-key --key-out ./teapot-ca.key",
        ),
    ])
    .workflow(&[
        Example::new(
            "Export the certificate",
            "teapot ca export ./teapot-ca.pem --json",
        )
        .output(
            r#"{"export":{"format":"pem","fingerprint_sha256":"AB:CD:...","certificate_path":"./teapot-ca.pem"},"advice":[]}"#,
        ),
        Example::new("Then trust it", "teapot ca install"),
    ]);

    /// Level 3 only with `--with-key`; the certificate alone is public.
    fn destructive(args: &CaExportArgs) -> Destructive {
        if args.with_key {
            Destructive::HumanOnly
        } else {
            Destructive::Reversible
        }
    }
}

// ---- ca install ----------------------------------------------------------

/// Which platform's steps to print.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Platform {
    /// The platform teapot is running on.
    #[default]
    Auto,
    /// Linux: NSS databases (Chromium, Chrome, Firefox) and the system bundle.
    Linux,
    /// macOS: the login and system keychains.
    Macos,
}

/// Arguments of `teapot ca install`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct CaInstallArgs {
    /// Print the steps for this platform instead of the current one.
    #[serde(default)]
    pub platform: Platform,
}

/// One place the root can be trusted, and the commands that do it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InstallTarget {
    /// Short name: `chromium`, `firefox`, `system-debian`, `login-keychain`.
    pub name: String,
    /// What it covers, one line.
    pub covers: String,
    /// `user` (no administrator rights) or `system` (needs `sudo`).
    pub scope: String,
    /// The exact commands, in order, with the real certificate path quoted.
    pub commands: Vec<String>,
    /// The commands that remove what `commands` added, in order.
    pub removal: Vec<String>,
}

/// One place an installed root must be removed, and the commands that do it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RemovalTarget {
    /// Short name: `chromium`, `firefox`, `system-debian`, `login-keychain`.
    pub name: String,
    /// What it covers, one line.
    pub covers: String,
    /// `user` (no administrator rights) or `system` (needs `sudo`).
    pub scope: String,
    /// The exact commands, in order. macOS matches the exact SHA-1 certificate
    /// hash; every other platform matches the full SHA-256 fingerprint. The
    /// Windows group has no commands: it lists manual steps.
    pub commands: Vec<String>,
}

/// The removal steps for one platform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RemovalGroup {
    /// `linux`, `macos` or `windows`.
    pub platform: String,
    /// The places to remove the root on that platform.
    pub targets: Vec<RemovalTarget>,
}

/// What `ca install` prints. It performs none of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CaInstructions {
    /// The platform the steps are for: `linux` or `macos`.
    pub platform: String,
    /// The certificate file the commands use (the CA's own public file).
    pub certificate_path: String,
    /// The fingerprint to compare with what the trust store shows.
    pub fingerprint_sha256: String,
    /// What trusting the root exposes you to, and to remove it when done.
    pub warning: String,
    /// Always false: teapot changes no trust store itself.
    pub performed: bool,
    /// The places to trust the root, user level first.
    pub targets: Vec<InstallTarget>,
}

/// `teapot ca install`: how to trust the CA, per platform; changes nothing.
#[derive(Debug)]
pub struct CaInstall;

impl Command for CaInstall {
    type Args = CaInstallArgs;
    type Output = CaInstructions;
    const SPEC: CommandSpec = CommandSpec::new(
        "ca.install",
        "Print the steps that make browsers and the system trust the CA",
        "install",
    )
    .about(
        "Prints the exact commands that add the CA root to the trust stores of this \
         platform: Linux NSS databases (Chromium, Chrome, Firefox) and the distribution \
         bundle, or the macOS keychains. It runs nothing and changes nothing: trust \
         stores are user and system configuration, so you run the commands you want. \
         Steps that need administrator rights say so. teapot never runs `sudo`.",
    )
    .args(&[])
    .examples(&[
        Example::new("Steps for this machine", "teapot ca install"),
        Example::new("Steps for macOS", "teapot ca install --platform macos"),
    ])
    .workflow(&[
        Example::new("Get the steps", "teapot ca install --json"),
        Example::new("Check the fingerprint afterwards", "teapot ca show"),
    ]);
}

// ---- ca regenerate -------------------------------------------------------

/// Arguments of `teapot ca regenerate`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct CaRegenerateArgs {
    /// Show what would be replaced and change nothing.
    #[serde(default)]
    pub dry_run: bool,
    /// Replace the CA even when its current certificate is missing, unreadable
    /// or malformed. The old root cannot then be identified, so no exact
    /// removal steps can be printed.
    #[serde(default)]
    pub force: bool,
}

/// A CA identified by its fingerprint and expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CaSummary {
    /// SHA-256 fingerprint of the certificate.
    pub fingerprint_sha256: String,
    /// End of validity, RFC 3339.
    pub not_after: String,
}

/// What `ca regenerate` did, or with `--dry-run` would do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CaRegenerated {
    /// Whether this was a dry run: nothing was changed.
    pub dry_run: bool,
    /// The root that was (or would be) replaced; absent if there was none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<CaSummary>,
    /// The new root; absent on a dry run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<CaSummary>,
    /// Whether a running engine now signs with the new root. False when no
    /// engine runs: the next start uses it.
    pub engine_updated: bool,
    /// What the replacement breaks.
    pub consequence: String,
    /// Regenerating does not revoke the old root: it stays trusted wherever
    /// it was installed until the removal steps are run.
    pub warning: String,
    /// The outgoing certificate, saved (public part only) before it was
    /// replaced; the removal steps use this file. Absent on a dry run or when
    /// there was no readable certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_certificate: Option<String>,
    /// `unidentified` when `--force` replaced a certificate that could not be
    /// read: no removal steps exist, and `warning` says what to do instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_root: Option<String>,
    /// How to remove the OLD root, by its fingerprint, for every platform.
    /// Empty on a dry run, and when `--force` replaced a certificate that
    /// could not be read (`old_root` is then `unidentified`).
    pub removal: Vec<RemovalGroup>,
}

// ---- ca removal ----------------------------------------------------------

/// Arguments of `teapot ca removal`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct CaRemovalArgs {
    /// A saved certificate (for example `retired/<sha256>.pem` in the CA
    /// directory, or one copied to another machine). Without it, the current
    /// CA certificate.
    #[serde(default)]
    pub certificate: Option<String>,
}

/// What `ca removal` prints. It performs none of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CaRemovalSteps {
    /// The certificate file the commands use.
    pub certificate_path: String,
    /// The SHA-256 fingerprint of the certificate (macOS commands use its SHA-1 hash; Windows is manual).
    pub fingerprint_sha256: String,
    /// What removing the root does and does not do.
    pub warning: String,
    /// Always false: teapot changes no trust store itself.
    pub performed: bool,
    /// The steps for every platform.
    pub removal: Vec<RemovalGroup>,
}

/// `teapot ca removal`: how to remove a CA root from the trust stores.
#[derive(Debug)]
pub struct CaRemoval;

impl Command for CaRemoval {
    type Args = CaRemovalArgs;
    type Output = CaRemovalSteps;
    const SPEC: CommandSpec = CommandSpec::new(
        "ca.removal",
        "Print the steps that remove a CA root from trust stores",
        "removal",
    )
    .about(
        "Prints the exact commands that remove one CA certificate from the trust stores \
         of every supported platform (Linux NSS, Firefox and system bundles; macOS login \
         and system keychains with their trust settings; Windows), including the names \
         older teapot versions used. Linux and NSS stores are matched by \
         full SHA-256, macOS by the certificate's exact SHA-1 hash; Windows is manual. \
         A command that deletes something reads the store again in the same command, and prints `removed` only when that read finds the root absent; the exit status of the tool alone never does. It runs nothing: you run the commands \
         you need, on each machine where the root was installed. Use `--certificate` with \
         a saved old root (the `retired/` directory in the CA directory) to clean up \
         after `teapot ca regenerate`, or on another device.",
    )
    .args(&[])
    .examples(&[Example::new("Remove the current root", "teapot ca removal")])
    .workflow(&[
        Example::new("Get the steps", "teapot ca removal --json"),
        Example::new("Check the fingerprint", "teapot ca show"),
    ]);
}

/// `teapot ca regenerate`: replace the CA with a new one.
#[derive(Debug)]
pub struct CaRegenerate;

impl Command for CaRegenerate {
    type Args = CaRegenerateArgs;
    type Output = CaRegenerated;
    const SPEC: CommandSpec = CommandSpec::new(
        "ca.regenerate",
        "Replace the CA with a new one (does not revoke the old root)",
        "regenerated",
    )
    .about(
        "Creates a new root key (ECDSA P-384) and certificate and replaces the old ones. \
         Every browser profile, device and tool that trusted the old root does not trust teapot's new \
         certificates until it trusts the new root (`teapot ca install`). This is NOT \
         revocation: the old root stays trusted wherever it was installed, and a copy of \
         the old key can still forge certificates there, until you remove the old root \
         from every store. Before replacing, teapot saves the old public certificate \
         under the CA directory in retired/ and prints the removal steps for exactly \
         that fingerprint (`teapot ca removal --certificate` prints them again later). It refuses \
         when the current certificate cannot be read, because the old root could then not be \
         identified; `--force` replaces it anyway. Use it when the key may have leaked, the root \
         has expired, or to change a P-256 root to P-384. \
         A running engine switches to the new root at once. Needs `--yes` when not \
         interactive; `--dry-run` shows what would be replaced.",
    )
    .mutating()
    .offline()
    .destructive(Destructive::Confirm)
    .examples(&[
        Example::new(
            "See what would be replaced",
            "teapot ca regenerate --dry-run",
        ),
        Example::new("Replace it, from a script", "teapot ca regenerate --yes"),
    ])
    .workflow(&[
        Example::new("Preview", "teapot ca regenerate --dry-run --json"),
        Example::new("Replace", "teapot ca regenerate --yes"),
        Example::new("Trust the new root", "teapot ca install"),
    ]);

    /// A dry run changes nothing, so it is level 1.
    fn destructive(args: &CaRegenerateArgs) -> Destructive {
        if args.dry_run {
            Destructive::Reversible
        } else {
            Destructive::Confirm
        }
    }
}
