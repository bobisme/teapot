//! Section `scope` of `config.toml`: the `[[scope]]` entries, in the serde form
//! of `teapot_core::scope::entry`.
//!
//! ```toml
//! [[scope]]
//! host = "example.com"
//! subdomains = true
//! path = "/*"
//!
//! [[scope]]
//! host = "app.example.net"
//! scheme = "https"
//! port = 443
//! path = "/api/*"
//! ```
//!
//! Each entry is checked when the file is read (a bad entry stops the load,
//! with the spelling to use): the host in canonical form, `scheme` only with
//! `port`, `subdomains` only on a name of two labels or more, a path glob that
//! starts with `/`; no duplicates, at most `teapot_core::scope::MAX_ENTRIES`.
//! An absent section is the empty scope: nothing is in scope, so originated
//! traffic is refused (bn-1xl) and relayed traffic is unaffected.
//!
//! Rewritten atomically by `teapot scope` (bn-3hf) through `Config::save`:
//!
//! ```
//! # let tmp = tempfile::tempdir()?;
//! # let path = tmp.path().join("config.toml");
//! use teapot_core::scope::ScopeEntry;
//! use teapot_store::config::Config;
//! use teapot_store::config::scope::Scope;
//!
//! let mut config = Config::load(&path)?;
//! let mut scope: Scope = config.section()?;
//! scope.0.add(ScopeEntry::parse("example.com")?.with_subdomains()?)?;
//! config.set_section(&scope)?;
//! config.save()?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! Owner: bn-1dh.

use serde::{Deserialize, Serialize};

use super::Applies::AtStart;
use super::{KeyInfo, Section, change_all};

/// Section `scope`: the project's scope. The value is the core type; the
/// newtype only gives it its place in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Scope(pub teapot_core::scope::Scope);

impl Section for Scope {
    const NAME: &'static str = "scope";
    // `change_with`: `scope add|remove|clear` (engine/commands/scope.rs `add`,
    // `remove`, `clear`) save the section and then `put_in_force` it.
    const KEYS: &'static [KeyInfo] = &change_all(
        [
            KeyInfo::new(
                "scope[].host",
                "string",
                None,
                AtStart,
                "The host, in canonical form; required",
            ),
            KeyInfo::new(
                "scope[].subdomains",
                "boolean",
                Some("false"),
                AtStart,
                "Include the subdomains; only on a name of two labels or more",
            ),
            KeyInfo::new(
                "scope[].scheme",
                "enum:http|https",
                None,
                AtStart,
                "Limit to one scheme; only with port. Unset: any",
            ),
            KeyInfo::new(
                "scope[].port",
                "integer",
                None,
                AtStart,
                "Limit to one port. Unset: any",
            )
            .range(1, 65_535),
            KeyInfo::new(
                "scope[].path",
                "string",
                Some("\"/*\""),
                AtStart,
                "A path glob that starts with /",
            ),
        ],
        "teapot scope add",
    );

    fn check_range(&self) -> Result<(), String> {
        // Every entry and the list were checked when they were read.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use teapot_core::names::canonical::canonicalize_authority;
    use teapot_core::scope::ScopeEntry;

    use super::*;
    use crate::config::{Config, ConfigError, SECTIONS};

    fn load(text: &str) -> Result<Config, ConfigError> {
        Config::parse_with(std::path::Path::new("config.toml"), text, SECTIONS)
    }

    #[test]
    fn reads_entries_and_absent_is_empty() {
        let config = load("").expect("empty file");
        assert!(config.section::<Scope>().expect("scope").0.is_empty());
        let config = load(
            r#"
[[scope]]
host = "example.com"
subdomains = true

[[scope]]
host = "app.example.net"
scheme = "https"
port = 443
path = "/api/*"

[[scope]]
host = "*.internal.example"

[[scope]]
host = "2001:db8::1"
"#,
        )
        .expect("load");
        let scope = config.section::<Scope>().expect("scope").0;
        let entries: Vec<String> = scope.entries().iter().map(ToString::to_string).collect();
        assert_eq!(
            entries,
            [
                "example.com (with subdomains)",
                "https://app.example.net path /api/*",
                "*.internal.example",
                "2001:db8::1",
            ]
        );
        let host = canonicalize_authority(b"deep.app.example.com").expect("host");
        assert!(scope.covers_host(&host));
    }

    #[test]
    fn bad_entries_stop_the_load_and_say_what_to_write() {
        for (text, needle) in [
            (
                "[[scope]]\nhost = \"Example.com\"\n",
                "write `Example.com` as `example.com`",
            ),
            (
                "[[scope]]\nhost = \"example.com:443\"\n",
                "give the port as `port`",
            ),
            (
                "[[scope]]\nhost = \"example.com\"\nscheme = \"https\"\n",
                "`scheme` needs `port`",
            ),
            ("[[scope]]\nhost = \"example.com\"\nport = 70000\n", "70000"),
            (
                "[[scope]]\nhost = \"example.com\"\nexclude = true\n",
                "unknown field",
            ),
            (
                "[[scope]]\nhost = \"com\"\nsubdomains = true\n",
                "single label",
            ),
            (
                "[[scope]]\nhost = \"a.example\"\n[[scope]]\nhost = \"a.example\"\n",
                "listed twice",
            ),
            ("scope = \"example.com\"\n", "scope"),
        ] {
            let err = load(text).expect_err(text).to_string();
            assert!(err.contains(needle), "{text}: {err}");
            assert!(err.contains("[scope]"), "{text}: {err}");
        }
    }

    #[test]
    fn rewrite_keeps_other_sections_and_round_trips() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("config.toml");
        std::fs::write(&path, "# keep me\n[proxy]\n").expect("write");
        let mut config = Config::load(&path).expect("load");
        let mut scope: Scope = config.section().expect("scope");
        for (text, subs, path_glob) in [
            ("example.com", true, None),
            ("https://app.example.net", false, Some("/api/*")),
            ("[2001:db8::1]:8443", false, None),
            ("*.b.example", false, None),
        ] {
            let mut e = ScopeEntry::parse(text).expect("entry");
            if subs {
                e = e.with_subdomains().expect("subdomains");
            }
            if let Some(p) = path_glob {
                e = e.with_path(p).expect("path");
            }
            assert_eq!(scope.0.add(e), Ok(true));
        }
        config.set_section(&scope).expect("set");
        config.save().expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("# keep me"), "{text}");
        assert!(text.contains("[[scope]]"), "{text}");
        assert!(text.contains("host = \"example.com\""), "{text}");
        let reloaded = Config::load(&path).expect("reload");
        assert_eq!(reloaded.section::<Scope>().expect("scope"), scope);

        // Cleared: the file still loads, as the empty scope.
        scope.0.clear();
        let mut config = reloaded;
        config.set_section(&scope).expect("set");
        config.save().expect("save");
        let again = Config::load(&path).expect("reload");
        assert!(again.section::<Scope>().expect("scope").0.is_empty());
    }
}
