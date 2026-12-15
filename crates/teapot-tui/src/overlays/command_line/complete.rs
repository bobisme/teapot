//! What the `:` line offers at the cursor: the next word of a command name, a
//! flag, a flag's choices, `@sel` for a flow, filter fields and values for a
//! filter.
//!
//! Where the cursor is in the grammar comes from the shared parser
//! ([`Catalog::cursor`], `teapot_api::registry::argv`); this module only
//! turns that into candidates.
//!
//! Owner: bn-fh0 (bn-2c0y moved the grammar out).

use teapot_api::registry::ArgSpec;
use teapot_api::registry::ValueType;
use teapot_api::registry::argv::{Catalog, Slot};
use teapot_api::shell::word as shell_word;

use crate::overlays::completion::{self, Candidate, Completion, SeenValues};

/// The selection, as commands take it.
pub const SELECTION: &str = "@sel";

/// What to offer at byte `cursor` of `line` (`seen` gives filter values).
/// `forced` (Tab) also offers at an empty word.
#[must_use]
pub fn complete(
    catalog: &Catalog,
    line: &str,
    cursor: usize,
    seen: &SeenValues,
    forced: bool,
) -> Option<Completion> {
    let at = catalog.cursor(line, cursor, forced)?;
    let current = at.word.as_str();
    if at.at_command
        && !current.starts_with('-')
        && (!current.is_empty() || forced || at.info.is_none() && !at.path.is_empty())
    {
        let items: Vec<Candidate> = catalog
            .children(&at.path)
            .into_iter()
            .filter(|s| s.starts_with(current))
            .map(|s| {
                let mut full = at.path.clone();
                full.push(s);
                Candidate::new(s, format!("{s} ")).detail(describe(catalog, &full))
            })
            .collect();
        if !items.is_empty() {
            return Some(Completion {
                replace: at.replace,
                items,
                field: None,
            });
        }
    }
    let info = at.info?;
    let items = match at.slot? {
        Slot::Value(spec) | Slot::Positional(spec) => values(spec, current, seen)?,
        Slot::Flag(given) => info
            .cli_args()
            .filter(|a| a.position.is_none())
            .filter(|a| {
                a.kind == teapot_api::registry::ArgKind::Repeated
                    || !given.iter().any(|g| g.name == a.name)
            })
            .map(|a| (a, format!("--{}", a.long)))
            .filter(|(_, long)| long.starts_with(current))
            .map(|(a, long)| {
                let insert = format!("{long} ");
                Candidate::new(long, insert).detail(first_sentence(a.help.as_deref()))
            })
            .collect(),
    };
    (!items.is_empty()).then_some(Completion {
        replace: at.replace,
        items,
        field: None,
    })
}

/// A command's summary, or a noun's verbs.
fn describe(catalog: &Catalog, path: &[&str]) -> String {
    catalog.get(&path.join(".")).map_or_else(
        || catalog.children(path).join(", "),
        |c| c.spec().summary.to_owned(),
    )
}

/// The values to offer for `spec` at the word `current`. Filter completion
/// replaces part of the word; its items are turned into whole words.
fn values(spec: &ArgSpec, current: &str, seen: &SeenValues) -> Option<Vec<Candidate>> {
    let simple = |list: Vec<&str>| {
        list.into_iter()
            .filter(|v| v.starts_with(current) && *v != current)
            .map(|v| Candidate::new(v, format!("{} ", shell_word(v))))
            .collect::<Vec<_>>()
    };
    match &spec.value {
        ValueType::Choice(choices) => {
            return Some(simple(choices.iter().map(String::as_str).collect()));
        }
        ValueType::Boolean => return Some(simple(vec!["true", "false"])),
        _ => {}
    }
    if spec.value_name.contains("FLOW") && SELECTION.starts_with(current) && current != SELECTION {
        return Some(vec![
            Candidate::new(SELECTION, format!("{SELECTION} ")).detail("the selected flow"),
        ]);
    }
    if spec.value_name.contains("FILTER") || spec.name == "filter" {
        let c = completion::complete(current, current.len(), seen, false)?;
        return Some(
            c.items
                .iter()
                .map(|cand| {
                    let (word, _) = c.apply(current, cand);
                    let word = word.trim_end();
                    let label = cand.label.clone();
                    let insert = if cand.insert.ends_with(' ') {
                        format!("{} ", shell_word(word))
                    } else {
                        shell_word(word)
                    };
                    Candidate::new(label, insert).detail(cand.detail.clone())
                })
                .collect(),
        );
    }
    None
}

fn first_sentence(text: Option<&str>) -> String {
    let text = text.unwrap_or("");
    let line = text.lines().next().unwrap_or("");
    line.split_once(". ").map_or(line, |(a, _)| a).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The public commands and the debug ones the CLI's own tests use.
    fn catalog() -> Catalog {
        Catalog::new(
            teapot_api::commands::all().expect("valid"),
            teapot_api::commands::debug::all().expect("valid"),
        )
        .expect("builds")
    }

    fn labels(c: &Completion) -> Vec<&str> {
        c.items.iter().map(|i| i.label.as_str()).collect()
    }

    #[test]
    fn completion_offers_nouns_verbs_flags_and_values() {
        let c = catalog();
        let seen = SeenValues::default();
        let at = |line: &str| complete(&c, line, line.len(), &seen, false);
        let got = at("flo").expect("nouns");
        assert_eq!(labels(&got), ["flows"]);
        assert_eq!(got.apply("flo", &got.items[0]).0, "flows ");
        let got = at("flows l").expect("verbs");
        assert_eq!(labels(&got), ["list"]);
        assert!(
            at("flows ").is_some_and(|g| labels(&g).contains(&"show")),
            "verbs of a noun"
        );
        let got = at("flows list --li").expect("flags");
        assert_eq!(labels(&got), ["--limit"]);
        let got = at("flows show @").expect("selection");
        assert_eq!(labels(&got), ["@sel"]);
        let got = at("flows list sta").expect("filter fields");
        assert_eq!(labels(&got), ["status:", "state:"]);
        assert_eq!(
            got.apply("flows list sta", &got.items[0]).0,
            "flows list status:"
        );
        let got = at("debug echo --fail ").expect("choices");
        assert!(labels(&got).contains(&"gate"), "{:?}", labels(&got));
        assert!(at("").is_none(), "nothing until Tab");
        assert!(complete(&c, "", 0, &seen, true).is_some_and(|g| g.items.len() > 5));
        assert!(at("flows list 'sta").is_none(), "inside quotes");
    }

    #[test]
    fn hostile_lines_do_not_panic() {
        let c = catalog();
        for line in ["\"", "'", "\\", "-", "--", "--=", "é ü", "flows list -é"] {
            for i in 0..=line.len() {
                let _ = complete(&c, line, i, &SeenValues::default(), true);
            }
        }
    }
}
