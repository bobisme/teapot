//! Section `intercept` of `config.toml`: the global on/off, the paused-flow
//! timeout, and the intercept rules (filter and direction).
//!
//! ```toml
//! [intercept]
//! enabled = true          # the global switch (default true)
//! timeout-secs = 300      # a paused flow waits at most this long (default: no limit)
//! on-timeout = "forward"  # or "drop" (default "forward")
//!
//! [[intercept.rules]]
//! name = "api-posts"
//! filter = "host:app.example.com and method:POST"
//! direction = "request"   # "request", "response" or "both" (default "request")
//!
//! [[intercept.rules]]
//! name = "errors"
//! filter = "status:500"
//! direction = "response"
//! enabled = false
//! ```
//!
//! A rule's `filter` is the filter language; absent means `in:scope`, as for
//! `[[rules]]`, so a rule with no filter never pauses out-of-scope traffic.
//! `name` follows the `[[rules]]` spelling (1 to [`NAME_MAX`] bytes of
//! `a-z 0-9 - _ .`, unique); a paused flow is tagged `intercept:<name>`.
//!
//! # The timeout
//!
//! A person at the TUI may take minutes over an edit, so by default a paused
//! flow waits for as long as its client keeps the connection open. An agent
//! or a client with its own timeout may want a bound: with `timeout-secs`
//! set, a flow still paused after that long is let go as `on-timeout` says,
//! `forward` (unchanged, as if resumed with no edit) or `drop`.
//!
//! Written by `teapot intercept` (bn-2bn) through `Config::set_section`.
//!
//! Owner: bn-1he.

use serde::{Deserialize, Serialize};

use super::Applies::AtStart;
pub use super::rules::Direction;
use super::{KeyInfo, Section};

/// Most intercept rules in one project.
pub const MAX_RULES: usize = 64;

/// Longest rule name, in bytes (as `[[rules]]`).
pub const NAME_MAX: usize = super::rules::NAME_MAX;

/// Longest filter, in bytes (as `[[rules]]`).
pub const FILTER_MAX: usize = super::rules::TEXT_MAX;

/// Longest `timeout-secs`: one day.
pub const TIMEOUT_MAX_SECS: u64 = 86_400;

/// Section `intercept` (module docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Intercept {
    /// The global switch: off, no flow is paused, whatever the rules say.
    pub enabled: bool,
    /// How long a paused flow waits for a decision; `None` waits as long as
    /// the client stays.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    /// What happens to a flow whose wait ran out.
    pub on_timeout: OnTimeout,
    /// The rules, in file order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<InterceptRule>,
}

impl Default for Intercept {
    fn default() -> Self {
        Self {
            enabled: true,
            timeout_secs: None,
            on_timeout: OnTimeout::Forward,
            rules: Vec::new(),
        }
    }
}

impl Section for Intercept {
    const NAME: &'static str = "intercept";
    // `change_with`: `intercept on|off` (`switch`) and `intercept rules
    // add|remove` (`add`, `remove`) in engine/commands/intercept.rs save the
    // section and `commit` replaces the live one. No command writes
    // `timeout-secs`, `on-timeout` or a rule's `enabled`.
    const KEYS: &'static [KeyInfo] = &[
        KeyInfo::new(
            "intercept.enabled",
            "boolean",
            Some("true"),
            AtStart,
            "The global switch: off, no flow is paused, whatever the rules say",
        )
        .change_with("teapot intercept on|off"),
        KeyInfo::new(
            "intercept.timeout-secs",
            "integer",
            None,
            AtStart,
            "Seconds a paused flow waits for a decision. Unset: as long as the client stays",
        )
        .range(1, TIMEOUT_MAX_SECS),
        KeyInfo::new(
            "intercept.on-timeout",
            "enum:forward|drop",
            Some("\"forward\""),
            AtStart,
            "What happens to a flow whose wait ran out: forward it unchanged or drop it",
        ),
        KeyInfo::new(
            "intercept.rules",
            "table-list",
            Some("[]"),
            AtStart,
            "Intercept rules, up to 64; `intercept rules add` writes them",
        )
        .change_with("teapot intercept rules add|remove"),
        KeyInfo::new(
            "intercept.rules[].name",
            "string",
            None,
            AtStart,
            "The rule's name, unique, 1 to 48 bytes of a-z 0-9 - _ . ; required",
        )
        .change_with("teapot intercept rules add"),
        KeyInfo::new(
            "intercept.rules[].filter",
            "string",
            Some("\"in:scope\""),
            AtStart,
            "Which flows the rule pauses, in the filter language",
        )
        .change_with("teapot intercept rules add"),
        KeyInfo::new(
            "intercept.rules[].direction",
            "enum:request|response|both",
            Some("\"request\""),
            AtStart,
            "Which message is paused",
        )
        .change_with("teapot intercept rules add"),
        KeyInfo::new(
            "intercept.rules[].enabled",
            "boolean",
            Some("true"),
            AtStart,
            "Off rules are kept but never pause anything",
        ),
    ];

    fn check_range(&self) -> Result<(), String> {
        if let Some(t) = self.timeout_secs
            && !(1..=TIMEOUT_MAX_SECS).contains(&t)
        {
            return Err(format!(
                "intercept.timeout-secs must be from 1 to {TIMEOUT_MAX_SECS}"
            ));
        }
        if self.rules.len() > MAX_RULES {
            return Err(format!("at most {MAX_RULES} intercept rules are allowed"));
        }
        let mut names = std::collections::HashSet::with_capacity(self.rules.len());
        for rule in &self.rules {
            rule.check()
                .map_err(|e| format!("intercept rule `{}`: {e}", rule.name.escape_debug()))?;
            if !names.insert(rule.name.as_str()) {
                return Err(format!("intercept rule `{}` is listed twice", rule.name));
            }
        }
        Ok(())
    }
}

impl Intercept {
    /// The rules that can pause anything: none while the switch is off.
    pub fn active_rules(&self) -> impl Iterator<Item = &InterceptRule> {
        self.rules.iter().filter(move |r| self.enabled && r.enabled)
    }
}

/// What a paused flow whose wait ran out does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OnTimeout {
    /// Sent on unchanged, as a resume with no edit.
    #[default]
    Forward,
    /// Dropped, as `drop`.
    Drop,
}

/// One intercept rule (module docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct InterceptRule {
    /// The rule's name: a flow it pauses is tagged `intercept:<name>`.
    pub name: String,
    /// Which flows it pauses; `None` is `in:scope`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    /// Which message it pauses.
    #[serde(default)]
    pub direction: Direction,
    /// Off rules are kept but never pause.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
}

impl InterceptRule {
    /// A rule pausing `direction` messages that match `filter`.
    #[must_use]
    pub fn new(name: &str, filter: Option<&str>, direction: Direction) -> Self {
        Self {
            name: name.to_owned(),
            filter: filter.map(str::to_owned),
            direction,
            enabled: true,
        }
    }

    /// The tag a flow this rule paused carries.
    #[must_use]
    pub fn tag(&self) -> String {
        format!("intercept:{}", self.name)
    }

    /// Checks the name and that the filter parses.
    ///
    /// # Errors
    ///
    /// What is wrong, naming the key.
    pub fn check(&self) -> Result<(), String> {
        check_name(&self.name)?;
        if let Some(filter) = &self.filter {
            if filter.len() > FILTER_MAX {
                return Err(format!("`filter` is longer than {FILTER_MAX} bytes"));
            }
            teapot_core::filter::parse(filter).map_err(|e| format!("filter: {e}"))?;
        }
        Ok(())
    }
}

fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > NAME_MAX {
        return Err(format!("`name` must be 1 to {NAME_MAX} bytes"));
    }
    let ok = name
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.'));
    if !ok || name.starts_with('-') {
        return Err(
            "`name` may hold lower-case letters, digits and `- _ .` only, and not start with `-`"
                .to_owned(),
        );
    }
    Ok(())
}

const fn yes() -> bool {
    true
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
const fn is_true(b: &bool) -> bool {
    *b
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::config::{Config, SECTIONS};

    fn parse(text: &str) -> Result<Intercept, String> {
        Config::parse_with(Path::new("config.toml"), text, SECTIONS)
            .map_err(|e| e.to_string())?
            .section::<Intercept>()
            .map_err(|e| e.to_string())
    }

    #[test]
    fn absent_is_on_with_no_rules_and_no_timeout() {
        let section = parse("").expect("empty");
        assert_eq!(section, Intercept::default());
        assert!(section.enabled);
        assert_eq!(section.active_rules().count(), 0);
    }

    #[test]
    fn reads_the_documented_example() {
        let text = r#"
[intercept]
timeout-secs = 300
on-timeout = "drop"

[[intercept.rules]]
name = "api-posts"
filter = "host:app.example.com and method:POST"

[[intercept.rules]]
name = "errors"
filter = "status:500"
direction = "response"
enabled = false
"#;
        let section = parse(text).expect("example");
        assert_eq!(section.timeout_secs, Some(300));
        assert_eq!(section.on_timeout, OnTimeout::Drop);
        assert_eq!(section.rules.len(), 2);
        assert_eq!(section.rules[0].direction, Direction::Request);
        assert_eq!(section.rules[0].tag(), "intercept:api-posts");
        let active: Vec<_> = section.active_rules().map(|r| r.name.as_str()).collect();
        assert_eq!(active, ["api-posts"]);
        let off = Intercept {
            enabled: false,
            ..section
        };
        assert_eq!(off.active_rules().count(), 0, "the switch wins");
    }

    #[test]
    fn refuses_bad_values_naming_the_key() {
        for (text, needle) in [
            ("[intercept]\ntimeout-secs = 0\n", "timeout-secs"),
            ("[intercept]\nbogus = 1\n", "bogus"),
            ("[[intercept.rules]]\nname = \"A\"\n", "`name`"),
            (
                "[[intercept.rules]]\nname = \"a\"\nfilter = \"host:\"\n",
                "filter",
            ),
            (
                "[[intercept.rules]]\nname = \"a\"\n[[intercept.rules]]\nname = \"a\"\n",
                "twice",
            ),
            (
                "[[intercept.rules]]\nname = \"a\"\ndirection = \"sideways\"\n",
                "sideways",
            ),
        ] {
            let err = parse(text).expect_err(text);
            assert!(err.contains(needle), "{text}: {err}");
        }
    }

    #[test]
    fn round_trips_through_set_section() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("config.toml");
        let mut config = Config::load(&path).expect("load");
        let section = Intercept {
            rules: vec![InterceptRule::new(
                "posts",
                Some("method:POST"),
                Direction::Both,
            )],
            ..Intercept::default()
        };
        config.set_section(&section).expect("set");
        config.save().expect("save");
        let reloaded = Config::load(&path).expect("reload");
        assert_eq!(reloaded.section::<Intercept>().expect("section"), section);
    }
}
