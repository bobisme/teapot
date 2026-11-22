//! `[authz]` (plan 9.3): `same-similarity`, the body similarity at or above
//! which a candidate response is `same` as the reference (default 0.95, the
//! constant in `teapot_core::authz`).
//!
//! ```toml
//! [authz]
//! # A candidate answer whose body is at least this similar to the
//! # reference's (0 to 1, after masking what varies between the two
//! # reference answers) is `same`; below it, `different`.
//! same-similarity = 0.95
//! ```
//!
//! `authz compare` (bn-yur1) reads it when it starts a comparison, so a
//! change applies to the next run; the engine does not cache it.
//!
//! Owner: bn-yur1. Registered in `super::SECTIONS` under its slot. M4,
//! notes/m4-layout.md.

use serde::{Deserialize, Serialize};
use teapot_core::authz::DEFAULT_SAME_SIMILARITY;

use super::Applies::AtStart;
use super::{KeyInfo, Section};

/// Section `authz` as written in `config.toml`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Authz {
    /// The similarity, 0 to 1, at or above which a candidate body is the
    /// same as the reference's.
    pub same_similarity: Option<f64>,
}

/// A value in section `authz` out of its range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("authz.same-similarity must be a number from 0 to 1 (such as 0.95)")]
pub struct BadAuthzConfig;

/// The settings with defaults applied.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AuthzConfig {
    /// `same-similarity`.
    pub same_similarity: f64,
}

impl Default for AuthzConfig {
    fn default() -> Self {
        Self {
            same_similarity: DEFAULT_SAME_SIMILARITY,
        }
    }
}

impl Authz {
    /// The settings with defaults applied.
    ///
    /// # Errors
    ///
    /// [`BadAuthzConfig`] for a similarity outside 0..=1 or not a number.
    pub fn resolve(&self) -> Result<AuthzConfig, BadAuthzConfig> {
        let same_similarity = self.same_similarity.unwrap_or(DEFAULT_SAME_SIMILARITY);
        if !same_similarity.is_finite() || !(0.0..=1.0).contains(&same_similarity) {
            return Err(BadAuthzConfig);
        }
        Ok(AuthzConfig { same_similarity })
    }
}

impl Section for Authz {
    const NAME: &'static str = "authz";
    const KEYS: &'static [KeyInfo] = &[KeyInfo::new(
        "authz.same-similarity",
        "number",
        Some("0.95"),
        AtStart,
        "Body similarity, 0 to 1, at or above which authz compare calls a candidate answer the same as the reference's (read when a comparison starts)",
    )];

    fn check_range(&self) -> Result<(), String> {
        self.resolve().map(drop).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, SECTIONS};
    use std::path::Path;

    fn parse(text: &str) -> Result<AuthzConfig, String> {
        let config =
            Config::parse_with(Path::new("c.toml"), text, SECTIONS).map_err(|e| e.to_string())?;
        let section: Authz = config.section().map_err(|e| e.to_string())?;
        section.resolve().map_err(|e| e.to_string())
    }

    #[test]
    fn the_default_is_the_classifier_constant() {
        assert_eq!(
            parse("").expect("empty").same_similarity,
            DEFAULT_SAME_SIMILARITY
        );
        assert!(
            (parse("[authz]\nsame-similarity = 0.8\n")
                .expect("set")
                .same_similarity
                - 0.8)
                .abs()
                < f64::EPSILON
        );
        assert!(
            (parse("[authz]\nsame-similarity = 1\n")
                .expect("integer")
                .same_similarity
                - 1.0)
                .abs()
                < f64::EPSILON
        );
    }

    #[test]
    fn out_of_range_and_unknown_keys_are_refused() {
        for bad in [
            "[authz]\nsame-similarity = 1.5\n",
            "[authz]\nsame-similarity = -0.1\n",
            "[authz]\nsame-similarity = nan\n",
            "[authz]\nsame-similarity = \"high\"\n",
            "[authz]\nsimilarity = 0.9\n",
        ] {
            assert!(parse(bad).is_err(), "accepted: {bad}");
        }
    }
}
