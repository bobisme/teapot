//! Per-host upstream transport selection, read at engine start.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::scope::{HostPattern, ScopeEntry};

use super::{Applies, KeyInfo, Section};

/// `[upstream]` settings. An empty map uses the native backend everywhere.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Upstream {
    /// Exact canonical hosts or `*.example.com` suffixes to backend names.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    backend: BTreeMap<String, String>,
}

impl Section for Upstream {
    const NAME: &'static str = "upstream";
    const KEYS: &'static [KeyInfo] = &[KeyInfo::new(
        "upstream.backend",
        "map",
        Some("{}"),
        Applies::AtStart,
        "Maps exact canonical hosts or wildcard subdomains to native or impersonate; native is the default, and a selected unavailable backend refuses the request",
    )];

    fn check_range(&self) -> Result<(), String> {
        self.rules().map(|_| ())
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
}
