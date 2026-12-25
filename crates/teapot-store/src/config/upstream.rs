//! Per-host upstream transport selection, read at engine start.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::names::canonical::WireHost;
use teapot_core::scope::{HostPattern, ScopeEntry};

use toml_edit::{Item, Table, Value};

use super::{Applies, Config, ConfigError, KeyInfo, Section};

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
            "Maps exact canonical hosts or wildcard subdomains to native or impersonate; native is the default, and a selected unavailable backend refuses the request; `teapot upstream backend set` edits one host without replacing the map",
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

    /// The configured `(host key, backend name)` entries, in key order.
    pub fn backend_entries(&self) -> impl Iterator<Item = (&str, &str)> {
        self.backend.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    /// The validated fallback profile name for the impersonate backend.
    #[must_use]
    pub fn impersonate_default_profile(&self) -> &str {
        &self.impersonate_default_profile
    }
}

/// The key under which `upstream.backend` holds `raw`.
///
/// It is the text [`Upstream::rules`] requires of a key, so a command's
/// spelling and the engine's lookup agree. Case, a trailing dot and internationalized labels
/// are normalised (`App.Example.Test.` is `app.example.test`).
///
/// # Errors
///
/// `raw` is not a host name or `*.example.com` pattern: it has a scheme, a
/// port or a path, or is an empty or invalid name. The text is not echoed.
pub fn backend_key(raw: &str) -> Result<String, String> {
    let invalid = || {
        "a host must be a host name or a *.example.com pattern, with no scheme, port or path"
            .to_owned()
    };
    let entry = ScopeEntry::parse(raw.trim()).map_err(|_| invalid())?;
    if entry.scheme().is_some() || entry.port().is_some() || !entry.path().matches_every_path() {
        return Err(invalid());
    }
    let key = entry.host().host_text();
    // The key must read back as itself, as `rules` requires.
    let again = ScopeEntry::parse(&key).map_err(|_| invalid())?;
    if again.host().host_text() != key {
        return Err(invalid());
    }
    Ok(key)
}

/// Whether `key`, an entry's key, is one IP address and no name (bn-228o): the
/// impersonate backend carries names only. Such an entry still loads.
#[must_use]
pub fn is_address(key: &str) -> bool {
    ScopeEntry::parse(key)
        .is_ok_and(|entry| matches!(entry.host(), HostPattern::Exact(WireHost::Address(_))))
}

/// The exact host of a runtime override (`upstream override clear`).
///
/// It is normalised like every other upstream host, through
/// [`backend_key`]. An override is for one exact host, so a `*.example.com`
/// pattern is refused (bn-2zg9).
///
/// # Errors
///
/// As [`backend_key`], or `raw` is a pattern. The text is not echoed.
pub fn override_host(raw: &str) -> Result<WireHost, String> {
    let key = backend_key(raw)?;
    let pattern =
        || "an override is for one exact host; a *.example.com pattern is not one".to_owned();
    match ScopeEntry::parse(&key).map_err(|_| pattern())?.host() {
        HostPattern::Exact(host) => Ok(host.clone()),
        _ => Err(pattern()),
    }
}

fn upstream_error(config: &Config, message: &str) -> ConfigError {
    ConfigError::Section {
        path: config.path().to_owned(),
        name: Upstream::NAME.to_owned(),
        message: message.to_owned(),
    }
}

/// The `[upstream.backend]` table of `config`, created when `create`.
fn backend_table(
    config: &mut Config,
    create: bool,
) -> Result<Option<&mut dyn toml_edit::TableLike>, ConfigError> {
    let path = config.path().to_owned();
    let fail = |what: &str| ConfigError::Section {
        path: path.clone(),
        name: Upstream::NAME.to_owned(),
        message: format!("`{what}` is not a table"),
    };
    let doc = config.document_mut();
    if !create && doc.get(Upstream::NAME).is_none() {
        return Ok(None);
    }
    let upstream = doc.entry(Upstream::NAME).or_insert_with(|| {
        let mut table = Table::new();
        table.set_implicit(true);
        Item::Table(table)
    });
    let Some(upstream) = upstream.as_table_like_mut() else {
        return Err(fail("upstream"));
    };
    if !create && upstream.get("backend").is_none() {
        return Ok(None);
    }
    let backend = upstream
        .entry("backend")
        .or_insert_with(|| Item::Table(Table::new()));
    backend
        .as_table_like_mut()
        .map(Some)
        .ok_or_else(|| fail("upstream.backend"))
}

/// Sets `host_key` to `backend` in `upstream.backend` and returns the backend
/// it had, if any. Only that key changes; every other entry and the comments
/// around it stay. `host_key` comes from [`backend_key`].
///
/// # Errors
///
/// [`ConfigError::Section`] naming `upstream` when `backend` is not `native`
/// or `impersonate`, or `upstream.backend` is not a table.
pub fn set_backend(
    config: &mut Config,
    host_key: &str,
    backend: &str,
) -> Result<Option<String>, ConfigError> {
    if !matches!(backend, "native" | "impersonate") {
        return Err(upstream_error(
            config,
            "upstream.backend values must be native or impersonate",
        ));
    }
    let previous = config.section::<Upstream>()?.backend.get(host_key).cloned();
    let missing = upstream_error(config, "upstream.backend could not be created");
    let table = backend_table(config, true)?.ok_or(missing)?;
    let mut value = Value::from(backend);
    if let Some(Item::Value(old)) = table.get(host_key) {
        // In place, so the comments around the value stay.
        *value.decor_mut() = old.decor().clone();
    }
    table.insert(host_key, Item::Value(value));
    Ok(previous)
}

/// Removes `host_key` from `upstream.backend` and returns the backend it had,
/// or `None` when it had none. Only that key changes.
///
/// # Errors
///
/// [`ConfigError::Section`] when `upstream.backend` is not a table.
pub fn remove_backend(config: &mut Config, host_key: &str) -> Result<Option<String>, ConfigError> {
    let previous = config.section::<Upstream>()?.backend.get(host_key).cloned();
    if previous.is_some()
        && let Some(table) = backend_table(config, false)?
    {
        table.remove(host_key);
    }
    Ok(previous)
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
    fn an_override_host_is_one_exact_host_spelled_like_a_backend_key() {
        let host = override_host("App.Example.TEST.").expect("a name");
        assert_eq!(
            teapot_core::scope::entry::host_text(&host),
            "app.example.test"
        );
        let address = override_host("127.0.0.1").expect("an address");
        assert_eq!(teapot_core::scope::entry::host_text(&address), "127.0.0.1");
        for bad in [
            "*.example.test",
            "https://app.example.test",
            "app.example.test:8443",
            "app.example.test/login",
            "",
        ] {
            assert!(override_host(bad).is_err(), "{bad:?}");
        }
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
