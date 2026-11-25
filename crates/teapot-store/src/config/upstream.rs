//! Per-host upstream transport selection, read at engine start.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::scope::{HostPattern, ScopeEntry};

use super::{Applies, KeyInfo, Section};

/// `[upstream]` settings. An empty map uses the native backend everywhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Upstream {
    /// Exact canonical hosts or `*.example.com` suffixes to backend names.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    backend: BTreeMap<String, String>,
    /// Browser profile used when a request has no recognizable browser UA.
    impersonate_default_profile: String,
}

impl Default for Upstream {
    fn default() -> Self {
        Self {
            backend: BTreeMap::new(),
            impersonate_default_profile: "chrome-149".to_owned(),
        }
    }
}

impl Section for Upstream {
    const NAME: &'static str = "upstream";
    const KEYS: &'static [KeyInfo] = &[
        KeyInfo::new(
            "upstream.backend",
            "map",
            Some("{}"),
            Applies::AtStart,
            "Maps exact canonical hosts or wildcard subdomains to native or impersonate; native is the default, and a selected unavailable backend refuses the request",
        ),
        KeyInfo::new(
            "upstream.impersonate-default-profile",
            "string",
            Some("\"chrome-149\""),
            Applies::AtStart,
            "Browser profile used only when an impersonated request has no recognizable Chrome, Firefox or Safari User-Agent",
        ),
    ];

    fn check_range(&self) -> Result<(), String> {
        self.rules()?;
        validate_profile_name(&self.impersonate_default_profile)
    }
}

impl Upstream {
    /// Compiles the configured host patterns and backend names.
    ///
    /// # Errors
    ///
    /// A pattern or backend name is invalid. The supplied values may be
    /// sensitive, so the error names the setting without echoing them.
    pub fn rules(&self) -> Result<BTreeMap<HostPattern, UpstreamBackend>, String> {
        self.backend
            .iter()
            .map(|(key, backend)| {
                let invalid = || {
                    "upstream.backend keys must be canonical hosts or *.example.com patterns"
                        .to_owned()
                };
                let entry = ScopeEntry::parse(key).map_err(|_| invalid())?;
                let pattern = entry.host();
                if entry.scheme().is_some() || entry.port().is_some() || pattern.host_text() != *key
                {
                    return Err(invalid());
                }
                let backend = match backend.as_str() {
                    "native" => UpstreamBackend::Native,
                    "impersonate" => UpstreamBackend::Impersonate,
                    _ => {
                        return Err(
                            "upstream.backend values must be native or impersonate".to_owned()
                        );
                    }
                };
                Ok((pattern.clone(), backend))
            })
            .collect()
    }

    /// The validated fallback profile name for the impersonate backend.
    #[must_use]
    pub fn impersonate_default_profile(&self) -> &str {
        &self.impersonate_default_profile
    }
}

fn validate_profile_name(profile: &str) -> Result<(), String> {
    let (family, major) = profile.split_once('-').ok_or_else(|| {
        "upstream.impersonate-default-profile must be chrome-N, firefox-N or safari-N".to_owned()
    })?;
    if !matches!(family, "chrome" | "firefox" | "safari")
        || major.is_empty()
        || !major.bytes().all(|byte| byte.is_ascii_digit())
        || major.parse::<u16>().is_err()
    {
        return Err(
            "upstream.impersonate-default-profile must be chrome-N, firefox-N or safari-N"
                .to_owned(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::config::{Config, SECTIONS};

    fn parse(text: &str) -> Result<Upstream, crate::config::ConfigError> {
        Config::parse_with(Path::new("config.toml"), text, SECTIONS)?.section::<Upstream>()
    }

    #[test]
    fn default_and_explicit_impersonate_profiles_are_checked() {
        assert_eq!(
            parse("")
                .expect("default upstream")
                .impersonate_default_profile(),
            "chrome-149"
        );
        assert_eq!(
            parse("[upstream]\nimpersonate-default-profile = \"firefox-151\"\n")
                .expect("explicit profile")
                .impersonate_default_profile(),
            "firefox-151"
        );
        for value in ["edge-148", "chrome", "chrome-latest", "Chrome-149"] {
            let error = parse(&format!(
                "[upstream]\nimpersonate-default-profile = \"{value}\"\n"
            ))
            .expect_err("invalid profile");
            assert!(
                error
                    .to_string()
                    .contains("upstream.impersonate-default-profile"),
                "{error}"
            );
        }
    }
}
