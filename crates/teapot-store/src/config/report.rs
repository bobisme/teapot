//! The `[report]` config section (plan 9.5).
//!
//! `operator`, the name the findings export's approval header prints
//! (notes/m5-plan-fixes.md, fix 15 and question 12). It is not a credential.
//! Not set, or only blanks, means the header leaves the operator out: it is
//! never taken from `$USER` or any other source, so a shared report names only
//! what someone chose to put there.
//!
//! ```toml
//! [report]
//! operator = "Jo Tester"
//! ```
//!
//! `findings export` reads it when it runs, so a change applies to the next
//! export.
//!
//! Owner: bn-2zjr (M5, notes/m5-layout.md). Registered in
//! `super::SECTIONS` under its slot.

use serde::{Deserialize, Serialize};

use super::Applies::AtStart;
use super::{KeyInfo, Section};

/// The longest operator name, in characters.
pub const MAX_OPERATOR_CHARS: usize = 128;

/// Section `report` as written in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Report {
    /// Who runs the test, for the approval header of a findings export.
    pub operator: Option<String>,
}

/// A value in section `report` that cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BadReportConfig {
    /// `operator` is longer than [`MAX_OPERATOR_CHARS`].
    #[error("report.operator is at most {MAX_OPERATOR_CHARS} characters")]
    OperatorTooLong,
    /// `operator` holds a control character (a newline would end the header
    /// line it is printed on).
    #[error("report.operator must not hold a control character or a line break")]
    OperatorControl,
}

/// The settings with defaults applied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReportConfig {
    /// The operator, trimmed; `None` when not set or blank.
    pub operator: Option<String>,
}

impl Report {
    /// The settings with defaults applied.
    ///
    /// # Errors
    ///
    /// [`BadReportConfig`] for an operator that is too long or holds a
    /// control character.
    pub fn resolve(&self) -> Result<ReportConfig, BadReportConfig> {
        let operator = self
            .operator
            .as_deref()
            .map(str::trim)
            .filter(|o| !o.is_empty());
        if let Some(name) = operator {
            if name.chars().count() > MAX_OPERATOR_CHARS {
                return Err(BadReportConfig::OperatorTooLong);
            }
            if name.chars().any(char::is_control) {
                return Err(BadReportConfig::OperatorControl);
            }
        }
        Ok(ReportConfig {
            operator: operator.map(ToOwned::to_owned),
        })
    }
}

impl Section for Report {
    const NAME: &'static str = "report";
    const KEYS: &'static [KeyInfo] = &[KeyInfo::new(
        "report.operator",
        "string",
        None,
        AtStart,
        "Who runs the test: printed in the approval header of a findings export; left out when not set, never taken from the user name (read when an export runs)",
    )];

    fn check_range(&self) -> Result<(), String> {
        self.resolve().map(drop).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::config::{Config, SECTIONS};

    fn parse(text: &str) -> Result<ReportConfig, String> {
        let config =
            Config::parse_with(Path::new("c.toml"), text, SECTIONS).map_err(|e| e.to_string())?;
        let section: Report = config.section().map_err(|e| e.to_string())?;
        section.resolve().map_err(|e| e.to_string())
    }

    #[test]
    fn the_operator_is_left_out_unless_set() {
        assert_eq!(parse("").expect("empty").operator, None);
        assert_eq!(parse("[report]\n").expect("table").operator, None);
        assert_eq!(
            parse("[report]\noperator = \"  \"\n")
                .expect("blank")
                .operator,
            None
        );
        assert_eq!(
            parse("[report]\noperator = \" Jo Tester \"\n")
                .expect("set")
                .operator
                .as_deref(),
            Some("Jo Tester")
        );
    }

    #[test]
    fn a_bad_operator_and_unknown_keys_are_refused() {
        let long = format!("[report]\noperator = \"{}\"\n", "x".repeat(129));
        for bad in [
            long.as_str(),
            "[report]\noperator = \"a\\nb\"\n",
            "[report]\noperator = 7\n",
            "[report]\nname = \"Jo\"\n",
        ] {
            assert!(parse(bad).is_err(), "accepted: {bad}");
        }
    }
}
