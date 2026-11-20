//! Section `browser`: `path`, `args` (both need user approval when they come
//! from a project).
//!
//! ```toml
//! [browser]
//! path = "/opt/chromium/chrome"          # a Chromium-based executable
//! args = ["--lang=de", "--disable-features=AutofillServerCommunication"]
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
//!
//! Both are things a copied project could use to run a program, so the
//! engine honours them only once the user approved their exact value
//! (`teapot browser --approve-config`, a typed confirmation); the approval
//! is kept in the user's state directory, never in the project (plan 13).
//!
//! Owner: bn-1a5.

use serde::{Deserialize, Serialize};

use super::Section;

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
];

/// Section `browser` as written in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Browser {
    /// The browser executable, an absolute path; unset means discovery.
    pub path: Option<String>,
    /// Extra switches, each starting with `--`.
    pub args: Vec<String>,
}

/// The switch name of `arg`: `--a-b` of `--a-b=value`.
#[must_use]
pub fn switch_name(arg: &str) -> &str {
    arg.split_once('=').map_or(arg, |(name, _)| name)
}

impl Browser {
    /// Whether anything is set: then the user must approve it.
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
