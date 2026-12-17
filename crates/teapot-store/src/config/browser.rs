//! Section `browser`: `path`, `args` (both need user approval when they come
//! from a project).
//!
//! ```toml
//! [browser]
//! path = "/opt/chromium/chrome"          # a Chromium-based executable
//! args = ["--lang=de", "--disable-features=AutofillServerCommunication"]
//! refuse-own-traffic = true              # the default
//! ```
//!
//! - `path`: the browser `teapot browser` starts instead of the first stock
//!   Chromium, Chrome, Brave or Edge found (plan 9.1, "Browser choice"). It
//!   must accept the flags teapot passes.
//! - `args`: extra switches. A `--disable-features=` value is merged into
//!   teapot's one `--disable-features` switch, since Chromium keeps only the
//!   last value of a repeated switch. Switches that turn the browser's
//!   sandbox off ([`SANDBOX_OFF`]) and switches teapot sets itself
//!   ([`RESERVED`]) are refused here, so `config set` refuses them too.
//! - `refuse-own-traffic` (default `true`, bn-2bfz): on a `teapot browser`
//!   session's own listener, the browser's own service calls (time checks,
//!   account checks, updates: the engine's `browser::own_traffic` table) are
//!   answered by teapot with a `403` and recorded, never sent; and
//!   (bn-1hox) so is any request that shows no evidence of coming from a
//!   page the person browsed (not a navigation, no `Referer` or `Origin`
//!   naming a page host) to a host neither in scope nor on the pass. A host
//!   the pass lists is never refused by it. `false` turns both off and
//!   relays them like any other request.
//!
//! `path` and `args` are things a copied project could use to run a program, so the
//! engine honours them only once the user approved their exact value
//! (`teapot browser --approve-config`, a typed confirmation, or bn-3rgp's
//! `teapot browser approve PATH --digest HEX`, pinned to the values the
//! caller saw); the approval is kept in the user's state directory, never in
//! the project (plan 13).
//!
//! Owner: bn-1a5; `refuse-own-traffic` bn-2bfz, its default deny bn-1hox.

use serde::{Deserialize, Serialize};

use super::Applies::AtStart;
use super::{KeyInfo, Section};

/// Most entries in `browser.args`.
pub const MAX_ARGS: usize = 64;

/// Longest `browser.path` or `browser.args` entry, in bytes.
pub const MAX_ARG_LEN: usize = 4096;

/// Switches that turn the browser's own sandbox off, or weaken it.
///
/// teapot never passes them, and refuses them from `browser.args` (plan 9.1:
/// target pages are hostile, and a renderer bug with the sandbox off is code
/// running as the user).
pub const SANDBOX_OFF: &[&str] = &[
    "--no-sandbox",
    "--disable-setuid-sandbox",
    "--disable-namespace-sandbox",
    "--disable-seccomp-filter-sandbox",
    "--disable-gpu-sandbox",
    "--no-zygote-sandbox",
    "--no-zygote",
    "--single-process",
    "--in-process-gpu",
    "--disable-web-security",
];

/// Switches teapot sets itself.
///
/// The proxy, the profile, the certificate pin, the control pipe and the
/// leak guards. A second value would replace teapot's (Chromium keeps the
/// last one), so they are refused from `browser.args`. `--disable-features`
/// is not here: it is merged.
pub const RESERVED: &[&str] = &[
    "--user-data-dir",
    "--proxy-server",
    "--proxy-bypass-list",
    "--proxy-pac-url",
    "--proxy-auto-detect",
    "--no-proxy-server",
    "--ignore-certificate-errors",
    "--ignore-certificate-errors-spki-list",
    "--remote-debugging-pipe",
    "--remote-debugging-port",
    "--remote-debugging-address",
    "--host-resolver-rules",
    "--webrtc-ip-handling-policy",
    "--force-webrtc-ip-handling-policy",
    "--enable-quic",
    "--disable-quic",
    "--headless",
    "--enable-features",
    // Clearance identity must be the browser's actual UA, not a configured
    // string paired with a different TLS/browser fingerprint.
    "--user-agent",
];

/// Section `browser` as written in `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Browser {
    /// The browser executable, an absolute path; unset means discovery.
    pub path: Option<String>,
    /// Extra switches, each starting with `--`.
    pub args: Vec<String>,
    /// Refuse the browser's own service calls on a session's listener
    /// (module docs). Written only when off.
    #[serde(skip_serializing_if = "is_true")]
    pub refuse_own_traffic: bool,
}

impl Default for Browser {
    fn default() -> Self {
        Self {
            path: None,
            args: Vec::new(),
            refuse_own_traffic: true,
        }
    }
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
const fn is_true(b: &bool) -> bool {
    *b
}

/// The switch name of `arg`: `--a-b` of `--a-b=value`.
#[must_use]
pub fn switch_name(arg: &str) -> &str {
    arg.split_once('=').map_or(arg, |(name, _)| name)
}

impl Browser {
    /// Whether `path` or `args` is set: then the user must approve them.
    /// (`refuse-own-traffic` runs nothing and needs no approval.)
    #[must_use]
    pub const fn is_set(&self) -> bool {
        self.path.is_some() || !self.args.is_empty()
    }

    fn check_arg(arg: &str) -> Result<(), String> {
        if arg.len() > MAX_ARG_LEN || arg.contains('\0') {
            return Err(format!(
                "browser.args: an entry is longer than {MAX_ARG_LEN} bytes or holds a NUL byte"
            ));
        }
        if !arg.starts_with("--") || arg.len() == 2 {
            return Err(format!(
                "browser.args: {arg:?} is not a switch; each entry is one `--name` or `--name=value`"
            ));
        }
        let name = switch_name(arg);
        if SANDBOX_OFF.contains(&name) {
            return Err(format!(
                "browser.args: {name} turns the browser's sandbox off; teapot never runs a browser without it"
            ));
        }
        if RESERVED.contains(&name) {
            return Err(format!(
                "browser.args: {name} is set by teapot itself (proxy, profile, certificate pin, leak guards) and cannot be overridden"
            ));
        }
        Ok(())
    }
}

impl Section for Browser {
    const NAME: &'static str = "browser";
    const KEYS: &'static [KeyInfo] = &[
        KeyInfo::new(
            "browser.path",
            "path",
            None,
            AtStart,
            "Absolute path of the Chromium-based browser `teapot browser` starts; needs your approval. Unset: the first stock browser found",
        ),
        KeyInfo::new(
            "browser.args",
            "string-list",
            Some("[]"),
            AtStart,
            "Extra browser switches, each `--name` or `--name=value`, up to 64; sandbox-off and teapot's own switches are refused; needs your approval",
        ),
        KeyInfo::new(
            "browser.refuse-own-traffic",
            "boolean",
            Some("true"),
            AtStart,
            "Answer the browser's own service calls with a 403 on a session's listener instead of sending them",
        ),
    ];

    fn check_range(&self) -> Result<(), String> {
        if let Some(path) = &self.path {
            if path.is_empty() || path.len() > MAX_ARG_LEN || path.contains('\0') {
                return Err(format!(
                    "browser.path must be a non-empty path of at most {MAX_ARG_LEN} bytes"
                ));
            }
            if !path.starts_with('/') {
                return Err(format!(
                    "browser.path {path:?} must be absolute, such as /usr/bin/chromium"
                ));
            }
        }
        if self.args.len() > MAX_ARGS {
            return Err(format!(
                "browser.args holds {} entries; at most {MAX_ARGS}",
                self.args.len()
            ));
        }
        self.args.iter().try_for_each(|a| Self::check_arg(a))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::config::{Config, ConfigError, SECTIONS};

    fn parse(text: &str) -> Result<Browser, ConfigError> {
        Config::parse_with(Path::new("c.toml"), text, SECTIONS)?.section::<Browser>()
    }

    #[test]
    fn absent_section_is_discovery_with_no_args() {
        let browser = parse("").expect("parse");
        assert_eq!(browser, Browser::default());
        assert!(!browser.is_set());
    }

    #[test]
    fn path_and_args_are_read() {
        let browser = parse(
            "[browser]\npath = \"/opt/chrome/chrome\"\nargs = [\"--lang=de\", \"--disable-features=A,B\"]\n",
        )
        .expect("parse");
        // skip-guard: test data: a path given to the code under test, never looked up here
        assert_eq!(browser.path.as_deref(), Some("/opt/chrome/chrome"));
        assert_eq!(browser.args, ["--lang=de", "--disable-features=A,B"]);
        assert!(browser.is_set());
    }

    #[test]
    fn sandbox_off_reserved_and_malformed_args_are_refused() {
        for (text, needle) in [
            ("[browser]\nargs = [\"--no-sandbox\"]\n", "sandbox"),
            (
                "[browser]\nargs = [\"--disable-setuid-sandbox\"]\n",
                "sandbox",
            ),
            ("[browser]\nargs = [\"--single-process\"]\n", "sandbox"),
            (
                "[browser]\nargs = [\"--proxy-server=http://evil:1\"]\n",
                "set by teapot",
            ),
            (
                "[browser]\nargs = [\"--user-data-dir=/home/me/.config/chromium\"]\n",
                "set by teapot",
            ),
            ("[browser]\nargs = [\"lang=de\"]\n", "not a switch"),
            ("[browser]\npath = \"chrome\"\n", "absolute"),
            ("[browser]\npath = \"\"\n", "non-empty"),
            ("[browser]\nbinary = \"/x\"\n", "binary"),
        ] {
            let err = parse(text).expect_err(text);
            assert!(
                matches!(&err, ConfigError::Section { name, .. } if name == "browser"),
                "{text}: {err}"
            );
            assert!(err.to_string().contains(needle), "{text}: {err}");
        }
    }

    #[test]
    fn refuse_own_traffic_is_on_by_default_and_written_only_when_off() {
        assert!(parse("").expect("parse").refuse_own_traffic);
        assert!(parse("[browser]\n").expect("parse").refuse_own_traffic);
        let off = parse("[browser]\nrefuse-own-traffic = false\n").expect("parse");
        assert!(!off.refuse_own_traffic);
        assert!(!off.is_set(), "needs no approval");
        let err = parse("[browser]\nrefuse-own-traffic = \"yes\"\n").expect_err("not a bool");
        assert!(err.to_string().contains("browser"), "{err}");
        let text = toml::to_string(&Browser::default()).expect("ser");
        assert!(!text.contains("refuse-own-traffic"), "{text}");
        let text = toml::to_string(&off).expect("ser");
        assert!(text.contains("refuse-own-traffic = false"), "{text}");
    }

    #[test]
    fn too_many_args_are_refused() {
        let args: Vec<String> = (0..=MAX_ARGS).map(|i| format!("\"--x{i}\"")).collect();
        let text = format!("[browser]\nargs = [{}]\n", args.join(","));
        assert!(parse(&text).is_err());
    }

    #[test]
    fn switch_names() {
        assert_eq!(switch_name("--a=b=c"), "--a");
        assert_eq!(switch_name("--a"), "--a");
    }
}
