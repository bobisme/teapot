//! The `[scan]` config section (plan 9.2).
//!
//! ```toml
//! [scan]
//! profile = "standard"     # quick | standard | thorough, unless --profile says
//! headers = ["User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host", "Origin"]
//! repro-max = 32           # findings minimised at scan end (bn-zjj3)
//! ```
//!
//! `headers` are the header names whose values are insertion points
//! (`teapot_core::points::Options::headers`); absent, they are
//! [`DEFAULT_HEADERS`]. A configured header a request does not send is
//! still a point (writing there adds it). Each name is an HTTP token, at
//! most [`MAX_HEADER_NAMES`] of them; `[]` scans no headers.
//!
//! The rate and concurrency are `[jobs] rate` and `[jobs] concurrency`
//! (one limiter for every job; notes/m5-plan-fixes.md question 16), not
//! keys here.
//!
//! Owner: bn-z0m3 (`profile`, `headers`); bn-zjj3 adds `repro-max` after
//! it (sequential edit). Registered in `super::SECTIONS` under bn-z0m3's
//! slot. M5, notes/m5-layout.md.

use serde::{Deserialize, Serialize};
use teapot_core::points::{DEFAULT_HEADERS, MAX_HEADER_NAMES};
use teapot_core::scan::Profile;

use super::Applies::AtStart;
use super::{KeyInfo, Section};

/// Longest header name accepted, in bytes.
pub const MAX_HEADER_NAME: usize = 256;

/// Section `scan` as written in `config.toml`; an absent key takes its
/// default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Scan {
    /// The profile when `--profile` is not given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<Profile>,
    /// Header names whose values are insertion points.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub headers: Option<Vec<String>>,
}

/// `[scan]` holds a value the scanner refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScanConfigError {
    /// More names than the points reader takes.
    #[error("scan.headers lists {0} names; at most {MAX_HEADER_NAMES}")]
    TooManyHeaders(usize),
    /// A name that is not an HTTP token.
    #[error(
        "scan.headers: {0:?} is not a header name (letters, digits and !#$%&'*+-.^_`|~, 1 to {MAX_HEADER_NAME} bytes)"
    )]
    BadHeader(String),
}

impl Scan {
    /// The profile (default `standard`).
    #[must_use]
    pub fn profile(&self) -> Profile {
        self.profile.unwrap_or_default()
    }

    /// The header point names: as written, or [`DEFAULT_HEADERS`].
    ///
    /// # Errors
    ///
    /// [`ScanConfigError`] for more than [`MAX_HEADER_NAMES`] names or one
    /// that is not an HTTP token.
    pub fn headers(&self) -> Result<Vec<String>, ScanConfigError> {
        let Some(names) = &self.headers else {
            return Ok(DEFAULT_HEADERS.iter().map(|&h| h.to_owned()).collect());
        };
        if names.len() > MAX_HEADER_NAMES {
            return Err(ScanConfigError::TooManyHeaders(names.len()));
        }
        if let Some(bad) = names.iter().find(|n| !is_token(n)) {
            return Err(ScanConfigError::BadHeader(bad.chars().take(64).collect()));
        }
        Ok(names.clone())
    }
}

/// An HTTP token (RFC 9110 5.6.2), 1 to [`MAX_HEADER_NAME`] bytes.
fn is_token(name: &str) -> bool {
    (1..=MAX_HEADER_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

impl Section for Scan {
    const NAME: &'static str = "scan";
    const KEYS: &'static [KeyInfo] = &[
        KeyInfo::new(
            "scan.profile",
            "enum:quick|standard|thorough",
            Some("\"standard\""),
            AtStart,
            "How much a scan tries when --profile is not given: quick (query, body, path), standard (every class, ambient once per host and session), thorough (everything everywhere)",
        ),
        KeyInfo::new(
            "scan.headers",
            "string-list",
            Some(
                "[\"User-Agent\", \"Referer\", \"X-Forwarded-For\", \"X-Forwarded-Host\", \"Origin\"]",
            ),
            AtStart,
            "Header names whose values are insertion points, up to 64; one a request does not send is still a point",
        ),
    ];

    fn check_range(&self) -> Result<(), String> {
        self.headers().map(drop).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, SectionEntry, entry};

    static REGISTRY: &[SectionEntry] = &[entry::<Scan>()];

    fn load(text: &str) -> Result<Config, crate::config::ConfigError> {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("config.toml");
        std::fs::write(&path, text).expect("write");
        Config::load_with(&path, REGISTRY)
    }

    fn scan(text: &str) -> Scan {
        load(text)
            .expect("load")
            .section::<Scan>()
            .expect("section")
    }

    #[test]
    fn scan_absent_section_is_standard_and_the_default_headers() {
        let s = scan("");
        assert_eq!(s.profile(), Profile::Standard);
        assert_eq!(s.headers().expect("headers"), DEFAULT_HEADERS);
    }

    #[test]
    fn scan_documented_header_default_is_the_constant() {
        let info = Scan::KEYS
            .iter()
            .find(|k| k.key == "scan.headers")
            .expect("key");
        let text = format!("[scan]\nheaders = {}\n", info.default.expect("default"));
        assert_eq!(scan(&text).headers().expect("headers"), DEFAULT_HEADERS);
    }

    #[test]
    fn scan_keys_set_the_profile_and_headers() {
        let s = scan("[scan]\nprofile = \"thorough\"\nheaders = [\"X-Api-Version\"]\n");
        assert_eq!(s.profile(), Profile::Thorough);
        assert_eq!(s.headers().expect("headers"), ["X-Api-Version"]);
        assert_eq!(
            scan("[scan]\nprofile = \"quick\"\n").profile(),
            Profile::Quick
        );
        assert_eq!(
            scan("[scan]\nheaders = []\n").headers().expect("h"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn scan_bad_values_and_unknown_keys_are_refused() {
        assert!(load("[scan]\nprofile = \"light\"\n").is_err());
        assert!(load("[scan]\nheaders = [\"Bad Name\"]\n").is_err());
        assert!(load("[scan]\nheaders = [\"\"]\n").is_err());
        let many: Vec<String> = (0..=MAX_HEADER_NAMES)
            .map(|i| format!("\"X-{i}\""))
            .collect();
        assert!(load(&format!("[scan]\nheaders = [{}]\n", many.join(", "))).is_err());
        assert!(load("[scan]\nrate = 10\n").is_err());
        // `repro-max` is bn-zjj3's, not yet a key.
        assert!(load("[scan]\nrepro-max = 32\n").is_err());
    }
}
