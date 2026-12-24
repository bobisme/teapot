//! `teapot doctor`: a list of independent checks of the installation, each
//! reported as ok, warn or fail with a one-line finding and the fix.
//!
//! Owner: bn-2sw.
//!
//! The installation checks are read-only: they change nothing on disk, start
//! no engine and make no network request. They run with or without an engine. When
//! any check fails the command exits 3 (the gate code) and still prints every
//! result, so one run shows everything that is wrong.
//!
//! There is no `--fix` (every check finds a problem the owner must decide
//! on: modes, a CA, a pass file). `--target <url>` is the separately bounded
//! M6 diagnostic and needs a running engine. The browser
//! sandbox check (needs the launcher of bn-1a5).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use teapot_core::flow::connection::UpstreamBackend;

use crate::registry::{ArgHint, Command, CommandSpec, Effect, Example, Redaction, ValueHint};

/// How one check came out.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    // Declaration order is severity order: `Ord` ranks `Fail` highest.
    /// Nothing wrong.
    Ok,
    /// Works, but something deserves attention (a CA close to expiry, a tool
    /// that is optional and missing).
    Warn,
    /// Something is broken that teapot needs. `doctor` exits 3.
    Fail,
}

impl CheckStatus {
    /// The status as a word, as it appears in text output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

/// The result of one check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DoctorCheck {
    /// The check's name: `platform`, `reactor`, `directories`, `config`,
    /// `database`, `ca`, `engine`, `socks5`, `pass`, `disk`, `playpen`, `fds`.
    pub id: String,
    /// `ok`, `warn` or `fail`.
    pub status: CheckStatus,
    /// True unless the check failed: a warning does not make `doctor` fail.
    pub ok: bool,
    /// What the check found, in one line.
    pub detail: String,
    /// The command or step that fixes it; absent when the status is `ok`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<crate::registry::CommandLine>,
    /// On the `ca` check, the type of the root's key, by the names `ca show`
    /// uses (`ecdsa-p384`, `ecdsa-p256`, ...). Absent from every other check,
    /// and when there is no root or it does not load.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_type: Option<String>,
    /// `doctor --target`'s bounded traffic report. Absent from installation
    /// checks and from `doctor` without a target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<DoctorTargetReport>,
}

/// One action the target diagnostic recommends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DoctorTargetAdvice {
    /// Stable kebab-case kind (`impersonate-needed`, `clearance-needed`,
    /// `owner-allowlist`, `loopback-hostname-needed`, `backend-unavailable`).
    #[serde(rename = "type")]
    pub kind: String,
    /// The recommendation in one line.
    pub message: String,
    /// The exact next command, when teapot has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<crate::registry::CommandLine>,
}

/// What one explicitly selected upstream backend observed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DoctorTargetBackend {
    /// `native` or `impersonate`.
    pub backend: UpstreamBackend,
    /// Whether this build contains the backend. An unavailable backend sends
    /// no request and has no challenge verdict.
    pub available: bool,
    /// Whether this invocation sends, or in a dry run would send, one GET
    /// with this backend. False when the backend is unavailable or the target
    /// form cannot safely represent the comparison.
    pub request_planned: bool,
    /// Whether request bytes are known to have been sent. Null in a dry run
    /// or when an absolute deadline made the wire outcome uncertain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_sent: Option<bool>,
    /// Whether the M4 classifier found a challenge; null for a dry run or an
    /// unavailable backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenged: Option<bool>,
    /// The classifier's vendor slug, only for a challenge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    /// A bounded backend failure. Earlier backend rows remain as evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Backend-specific next steps. Empty means this backend reached content.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advice: Vec<DoctorTargetAdvice>,
}

/// The bounded network portion of `doctor --target`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DoctorTargetReport {
    /// The URL checked (userinfo is refused by URL parsing).
    pub url: String,
    /// True when no traffic was sent and no unit was spent.
    pub dry_run: bool,
    /// Number of GETs known sent, or that would be sent in a dry run. A row
    /// with `request_sent: null` records a deadline-ambiguous attempt.
    pub requests: u8,
    /// One row per planned backend, in request order.
    pub backends: Vec<DoctorTargetBackend>,
}

/// Arguments for target diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DoctorArgs {
    /// Optional target URL for diagnostics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Compare the optional browser-profile backend after the native
    /// preflight. A hostname is resolved once and every answer must be
    /// loopback before one exact address is pinned; an IP literal remains
    /// native-only with advice.
    #[serde(default)]
    pub fingerprint_trial: bool,
    /// Print the exact GET count and send nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// `teapot doctor`.
#[derive(Debug)]
pub struct Doctor;

impl Command for Doctor {
    type Args = DoctorArgs;
    type Output = Vec<DoctorCheck>;
    const SPEC: CommandSpec = CommandSpec::new(
        "doctor",
        "Check the installation and say what is wrong",
        "checks",
    )
    .about(
        "Runs independent checks and reports each as ok, warn or fail with a one-line \
         finding and a fix: platform and kernel, the I/O reactor, directories and their \
         modes, config.toml (ranges included), the project database, the CA (modes, expiry \
         and key type), whether an engine holds the project and answers, SOCKS5 availability and listener exposure, \
         the pass file (from `TEAPOT_PASS` or `[pass] path` in config.toml), free \
         disk space against the budget, playpen, and the file-descriptor limit against \
         the connection cap. Without `--target` it changes nothing, uses no network and works with or without \
         an engine. The registry classifies an actual target invocation as mutating and audits it because \
         it can emit traffic; ordinary doctor and a target dry run remain read-only, unaudited, and write nothing. \
         With `--target URL`, a running engine sends one native GET through scope and \
         the pass, spends one request unit, and reports the M4 challenge classification. \
         `--fingerprint-trial` adds one impersonating GET only for a hostname whose every \
         resolved or configured address is loopback; it pins one proved address while retaining \
         the hostname for Host and TLS. A literal IP remains native-only and reports that the \
         comparison needs a loopback hostname. Any mixed or non-loopback answer is refused before \
         target traffic, as is an incomplete bounded resolver answer or configured upstream proxy. \
         Target mode has one absolute wall deadline across resolution and every backend and closes a \
         response when its body crosses 64 KiB. The installation checks run after the target, on a \
         thread of their own, so they do not count against that deadline and never block the engine; \
         the browser-sandbox check may take up to 30 s more when a Chromium is found. A later backend failure remains a structured failing \
         row beside evidence from earlier requests. The command never solves a \
         challenge, follows a redirect, or sends a method other than GET. `--dry-run` prints the \
         exact request count, sends nothing and spends nothing. Exits 0 when no check failed and \
         3 when one did (warnings do not fail). With --json each installation check has `id`, \
         `status`, `ok`, `detail` and `fix`; the `ca` row also has `key_type`, and the target row \
         a structured `target` report.",
    )
    .mutating()
    .offline()
    .sends()
    .args(&[
        ArgHint::flag("target")
            .value_name("URL")
            .redact(Redaction::Url)
            .hint(ValueHint::Url),
        ArgHint::flag("fingerprint_trial"),
    ])
    .columns(&["id", "status", "detail", "fix"])
    .wide_as_blocks()
    .examples(&[
        Example::new("Check everything", "teapot doctor"),
        Example::new("As JSON for a script", "teapot doctor --json"),
        Example::new("Check one project", "teapot doctor --project ~/tests/acme"),
        Example::new(
            "Preflight one scoped target with native transport",
            "teapot doctor --target https://app.example.test --json",
        ),
        Example::new(
            "Preview a loopback fingerprint trial without traffic",
            "teapot doctor --target https://localhost:8443/app/challenge/fingerprint \
             --fingerprint-trial --dry-run --json",
        ),
    ])
    .workflow(&[
        Example::new("Find what is wrong", "teapot doctor --json"),
        Example::new(
            "Preview the bounded target preflight",
            "teapot doctor --target https://app.example.test --dry-run --json",
        ),
        Example::new(
            "Run its one native GET through scope and the pass",
            "teapot doctor --target https://app.example.test --json",
        ),
        Example::new("Fix the CA it names", "teapot ca regenerate --dry-run"),
        Example::new("Check again", "teapot doctor"),
    ]);

    fn effect(args: &Self::Args) -> Effect {
        if args.target.is_some() && !args.dry_run {
            Effect::Mutating
        } else {
            Effect::ReadOnly
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Doctor, DoctorArgs};
    use crate::registry::{Command, Effect};

    #[test]
    fn effect_is_argument_aware_while_sending_capability_stays_declared() {
        let commands = crate::commands::all().expect("command declarations");
        let spec = commands
            .iter()
            .find(|info| info.name() == "doctor")
            .expect("doctor")
            .spec();
        assert_eq!(spec.effect, Effect::Mutating);
        assert!(spec.sends);
        assert!(spec.runs_offline());
        assert_eq!(Doctor::effect(&DoctorArgs::default()), Effect::ReadOnly);
        assert_eq!(
            Doctor::effect(&DoctorArgs {
                target: Some("https://example.test/".to_owned()),
                ..DoctorArgs::default()
            }),
            Effect::Mutating
        );
        assert_eq!(
            Doctor::effect(&DoctorArgs {
                target: Some("https://example.test/".to_owned()),
                dry_run: true,
                ..DoctorArgs::default()
            }),
            Effect::ReadOnly
        );
    }
}
