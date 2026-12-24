//! Section `noise`: additions to and exceptions from the bundled noise list
//! (plan 4; bn-272e).
//!
//! ```toml
//! [noise]
//! # More traffic to class as noise. Each entry has a host, a path or both,
//! # and a class: static, telemetry or browser.
//! extra = [
//!   { host = "metrics.corp.example", class = "telemetry" },   # the host and its subdomains
//!   { host = "app.corp.example", path = "/rum/*", class = "telemetry" },
//!   { path = "*/heartbeat", class = "browser" },
//! ]
//! # Hosts that are never noise, whatever the bundled list or `extra` says.
//! never = ["analytics.target.example", "*.api.target.example"]
//! ```
//!
//! A host is a name (`example.com`: it and its subdomains) or `*.example.com`
//! (its subdomains only). A path is a glob over the path without its query
//! (`*` is the only wildcard) and starts with `/` or `*`. Matching is case
//! blind for hosts and case sensitive for paths.
//!
//! The classifier itself is pure, in `teapot_core::noise` (the rules, in
//! order, are in its module docs): `never` beats everything, an `extra` entry
//! beats scope (the person wrote it), and traffic to a host in scope is
//! otherwise never noise.
//!
//! When it applies: the engine reads `[noise]` at start-up, and a flow's class
//! is stored when the flow is captured. A change takes effect after the engine
//! restarts, for flows captured from then on; stored flows keep their class.
//!
//! Owner: bn-272e.

use serde::{Deserialize, Serialize};
use teapot_core::noise::{ExtraSpec, NoiseClass, NoiseError, NoiseRules};

use super::Applies::AtStart;
use super::{KeyInfo, Section};

/// One `extra` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Extra {
    /// A host (`example.com`, or `*.example.com` for subdomains only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// A path glob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// `static`, `telemetry` or `browser`.
    pub class: NoiseClass,
}

/// Section `noise` as written in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Noise {
    /// More traffic to class as noise.
    pub extra: Vec<Extra>,
    /// Hosts that are never noise.
    pub never: Vec<String>,
}

impl Section for Noise {
    const NAME: &'static str = "noise";
    const KEYS: &'static [KeyInfo] = &[
        KeyInfo::new(
            "noise.extra",
            "table-list",
            Some("[]"),
            AtStart,
            "More traffic to class as noise; the engine reads it at start-up, for flows captured from then on",
        ),
        KeyInfo::new(
            "noise.extra[].host",
            "string",
            None,
            AtStart,
            "A host (example.com: it and its subdomains) or *.example.com (subdomains only); needs a host or a path",
        ),
        KeyInfo::new(
            "noise.extra[].path",
            "string",
            None,
            AtStart,
            "A path glob over the path without its query; starts with / or *; the path / also covers a URL with nothing after the host",
        ),
        KeyInfo::new(
            "noise.extra[].class",
            "enum:static|telemetry|browser",
            None,
            AtStart,
            "The noise class to give; required",
        ),
        KeyInfo::new(
            "noise.never",
            "string-list",
            Some("[]"),
            AtStart,
            "Hosts that are never noise, whatever the bundled list or extra says",
        ),
    ];

    fn check_range(&self) -> Result<(), String> {
        self.resolve().map(drop).map_err(|e| format!("noise: {e}"))
    }
}

impl Noise {
    /// The classifier rules: the bundled list plus these entries.
    ///
    /// # Errors
    ///
    /// [`NoiseError`] for an entry with no host and no path, a bad host or
    /// path, or class `none`.
    pub fn resolve(&self) -> Result<NoiseRules, NoiseError> {
        let extra: Vec<ExtraSpec> = self
            .extra
            .iter()
            .map(|e| ExtraSpec {
                host: e.host.clone(),
                path: e.path.clone(),
                class: e.class,
            })
            .collect();
        NoiseRules::new(&extra, &self.never)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, SectionEntry, entry};
    use teapot_core::noise::NoiseInput;

    static REGISTRY: &[SectionEntry] = &[entry::<Noise>()];

    fn load(text: &str) -> Result<Config, crate::config::ConfigError> {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("config.toml");
        std::fs::write(&path, text).expect("write");
        Config::load_with(&path, REGISTRY)
    }

    #[test]
    fn absent_section_is_the_bundled_list() {
        let config = load("").expect("load");
        let rules = config
            .section::<Noise>()
            .expect("section")
            .resolve()
            .expect("ok");
        let ask = |host: &str| {
            rules.classify(&NoiseInput {
                host: Some(host),
                ..NoiseInput::default()
            })
        };
        assert_eq!(ask("api.segment.io"), NoiseClass::Telemetry);
        assert_eq!(ask("target.test"), NoiseClass::None);
    }

    #[test]
    fn extra_and_never_are_read() {
        let config = load(
            "[noise]\n\
             extra = [{ host = \"metrics.corp.test\", class = \"telemetry\" }, \
                      { path = \"/rum/*\", class = \"browser\" }]\n\
             never = [\"api.segment.io\"]\n",
        )
        .expect("load");
        let rules = config
            .section::<Noise>()
            .expect("section")
            .resolve()
            .expect("ok");
        let ask = |host: &str, path: &str| {
            rules.classify(&NoiseInput {
                method: Some("POST"),
                host: Some(host),
                path: Some(path),
                ..NoiseInput::default()
            })
        };
        assert_eq!(ask("x.metrics.corp.test", "/"), NoiseClass::Telemetry);
        assert_eq!(ask("other.test", "/rum/a"), NoiseClass::Browser);
        assert_eq!(ask("api.segment.io", "/v1/t"), NoiseClass::None);
    }

    #[test]
    fn bad_entries_are_refused_at_load() {
        for text in [
            "[noise]\nextra = [{ class = \"telemetry\" }]\n",
            "[noise]\nextra = [{ host = \"a.test\", class = \"none\" }]\n",
            "[noise]\nextra = [{ host = \"a.test\", class = \"loud\" }]\n",
            "[noise]\nextra = [{ host = \"a.test\" }]\n",
            "[noise]\nextra = [{ host = \"a.test\", class = \"static\", color = 1 }]\n",
            "[noise]\nnever = [\"a b\"]\n",
            "[noise]\nnever = [\"\"]\n",
            "[noise]\nextras = []\n",
        ] {
            assert!(load(text).is_err(), "{text}");
        }
    }
}
