//! Section `pass`: pass path, `relay`, `required`.
//!
//! ```toml
//! [pass]
//! path = "engagement.pass.toml"   # relative to the project directory
//! relay = "allow"                 # or "block"
//! required = false
//! enforce = true                  # run the engine under playpen when it can
//! ```
//!
//! - `path`: the attached hallpass pass (`teapot pass attach` writes it).
//!   `--pass FILE` and `TEAPOT_PASS` override it for one run (plan 9.5,
//!   "Attaching"). teapot never writes the pass itself.
//! - `relay`: what happens to requests a client sends through the proxy
//!   unchanged when their address is not in the pass (plan 1.5 point 2):
//!   `allow` (the default) relays them tagged `off-pass`; `block` refuses them
//!   with a local 403 that names the address. Under `--enforce` the engine
//!   uses `block` whatever this says.
//! - `required`: with no pass attached every traffic-sending path refuses
//!   (plan 1.5 point 3). Default `false`: no pass is `unbound`.
//! - `enforce`: `false` opts out of running the engine under playpen, as
//!   `--no-enforce` does for one run (plan 1.5 point 4); unset or `true`
//!   leaves the default (on when a pass is attached on Linux and `playpen
//!   doctor` passes). `--enforce` overrides `false`. Added by bn-wzw.
//!
//! The engine reads this at start-up; the gate (`teapot_engine::gate`)
//! applies it.
//!
//! Owner: bn-3e1. Locked keys are enforced by bn-3p1.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::Applies::AtStart;
use super::{KeyInfo, Section};

/// `pass.relay`: what to do with unchanged relayed traffic to an address the
/// pass does not list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Relay {
    /// Relay it, tagged `off-pass`.
    #[default]
    Allow,
    /// Refuse it with a local 403 naming the address.
    Block,
}

impl Relay {
    /// The spelling in `config.toml`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Block => "block",
        }
    }
}

/// Section `pass` as written in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Pass {
    /// The attached pass file; relative paths are relative to the project
    /// directory.
    pub path: Option<PathBuf>,
    /// The relay policy; unset means [`Relay::Allow`].
    pub relay: Option<Relay>,
    /// Refuse traffic when no pass is attached; unset means `false`.
    pub required: Option<bool>,
    /// `false` turns off running under playpen (bn-wzw); unset is the
    /// default.
    pub enforce: Option<bool>,
}

impl Section for Pass {
    const NAME: &'static str = "pass";
    const KEYS: &'static [KeyInfo] = &[
        KeyInfo::new(
            "pass.path",
            "path",
            None,
            AtStart,
            "The attached hallpass pass, relative to the project directory; `pass attach` writes it. Unset: no pass attached",
        ),
        KeyInfo::new(
            "pass.relay",
            "enum:allow|block",
            Some("\"allow\""),
            AtStart,
            "What happens to a request relayed unchanged to an address the pass does not list: allow tags it off-pass, block refuses it",
        ),
        KeyInfo::new(
            "pass.required",
            "boolean",
            Some("false"),
            AtStart,
            "With no pass attached, every traffic-sending path refuses",
        ),
        KeyInfo::new(
            "pass.enforce",
            "boolean",
            None,
            AtStart,
            "false runs the engine without playpen. Unset: on when a pass is attached on Linux and `playpen doctor` passes",
        ),
    ];

    fn check_range(&self) -> Result<(), String> {
        // `path` is relative to the project directory, so it is checked at
        // engine start.
        Ok(())
    }
}

impl Pass {
    /// The relay policy written here (the default when unset).
    #[must_use]
    pub fn relay(&self) -> Relay {
        self.relay.unwrap_or_default()
    }

    /// Whether a pass is required.
    #[must_use]
    pub fn required(&self) -> bool {
        self.required.unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::config::{Config, ConfigError, SECTIONS};

    #[test]
    fn absent_section_is_unbound_allow_not_required() {
        let config = Config::parse_with(Path::new("c.toml"), "", SECTIONS).expect("parse");
        let pass = config.section::<Pass>().expect("section");
        assert_eq!(pass, Pass::default());
        assert_eq!(pass.relay(), Relay::Allow);
        assert!(!pass.required());
        assert!(pass.path.is_none());
    }

    #[test]
    fn every_key_is_read() {
        let text =
            "[pass]\npath = \"p.pass.toml\"\nrelay = \"block\"\nrequired = true\nenforce = false\n";
        let config = Config::parse_with(Path::new("c.toml"), text, SECTIONS).expect("parse");
        let pass = config.section::<Pass>().expect("section");
        assert_eq!(pass.path.as_deref(), Some(Path::new("p.pass.toml")));
        assert_eq!(pass.relay(), Relay::Block);
        assert!(pass.required());
        assert_eq!(pass.enforce, Some(false));
    }

    #[test]
    fn misspelt_keys_and_values_are_refused() {
        for text in [
            "[pass]\nrequird = true\n",
            "[pass]\nrelay = \"permit\"\n",
            "[pass]\nrequired = \"yes\"\n",
        ] {
            let err = Config::parse_with(Path::new("c.toml"), text, SECTIONS).expect_err(text);
            assert!(
                matches!(&err, ConfigError::Section { name, .. } if name == "pass"),
                "{text}: {err}"
            );
        }
    }
}
