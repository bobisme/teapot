//! `teapot guide [topic]`: task recipes for the M1 commands.
//!
//! Owner: bn-2nv.
//!
//! The command is declared and answered in `teapot-api::commands::guide` (the
//! recipes are data there). This module holds what only the binary can check:
//! that every example in every help, and every step of every recipe, is
//! accepted by the real argument parser, and that the recipes and the commands
//! name each other exactly.

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::ffi::OsString;

    use clap::error::ErrorKind;
    use teapot_api::commands::guide::{TOPICS, command_of, split_command_line};
    use teapot_api::registry::{CommandInfo, Exit};

    use crate::catalog;
    use crate::cli::{Catalog, EXIT_CODES};

    /// Whether the real parser accepts `line`; `--help` counts (clap answers
    /// it with an error that is not one).
    fn accepted(catalog: &Catalog, line: &str) -> Result<Option<String>, String> {
        let words = split_command_line(line);
        assert_eq!(words.first().map(String::as_str), Some("teapot"), "{line}");
        let args: Vec<OsString> = words.iter().map(OsString::from).collect();
        match catalog.parse(&args) {
            Ok(parsed) => Ok(Some(parsed.info.name().to_owned())),
            Err(e) if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) => {
                Ok(None)
            }
            Err(e) => Err(format!("{line}: {}", e.render())),
        }
    }

    fn public(catalog: &Catalog) -> Vec<CommandInfo> {
        catalog.public().cloned().collect()
    }

    #[test]
    fn every_example_and_workflow_step_parses_with_the_real_parser() {
        let catalog = catalog().expect("builds");
        let infos = public(&catalog);
        assert!(infos.len() >= 30, "{} commands", infos.len());
        let mut failures = Vec::new();
        for info in &infos {
            let spec = info.spec();
            for (kind, list) in [("example", spec.examples), ("workflow", spec.workflow)] {
                for e in list {
                    match accepted(&catalog, e.command) {
                        Err(why) => failures.push(format!("{} {kind}: {why}", info.name())),
                        Ok(Some(ran)) => {
                            // The line runs the command the table says it does.
                            let by_words = command_of(&infos, e.command).map(CommandInfo::name);
                            if by_words != Some(ran.as_str()) {
                                failures.push(format!("{}: {} runs {ran}", info.name(), e.command));
                            }
                            if kind == "example" && ran != info.name() {
                                failures.push(format!(
                                    "{}: example {} runs {ran}",
                                    info.name(),
                                    e.command
                                ));
                            }
                        }
                        Ok(None) => {}
                    }
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn every_guide_step_parses_and_names_a_command() {
        let catalog = catalog().expect("builds");
        let infos = public(&catalog);
        let mut failures = Vec::new();
        for topic in TOPICS {
            for step in topic.steps {
                match accepted(&catalog, step.command) {
                    Err(why) => failures.push(format!("{}: {why}", topic.name)),
                    Ok(_) if command_of(&infos, step.command).is_none() => {
                        failures.push(format!("{}: {} names no command", topic.name, step.command));
                    }
                    Ok(_) => {}
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn the_guide_mentions_every_command_and_only_commands() {
        let catalog = catalog().expect("builds");
        let infos = public(&catalog);
        let mentioned: BTreeSet<&str> = TOPICS
            .iter()
            .flat_map(|t| t.steps)
            .filter_map(|s| command_of(&infos, s.command))
            .map(CommandInfo::name)
            .collect();
        let missing: Vec<&str> = infos
            .iter()
            .map(CommandInfo::name)
            .filter(|n| !mentioned.contains(n))
            .collect();
        assert!(
            missing.is_empty(),
            "no `teapot guide` recipe mentions {missing:?}: add a step to the topic it belongs to"
        );
    }

    #[test]
    fn the_exit_code_line_names_every_code_with_its_meaning() {
        let meanings = [
            (Exit::Success, "0 ok"),
            (Exit::Usage, "1 usage error"),
            (Exit::System, "2 system error"),
            (Exit::GateFailed, "3 gate failed"),
            (Exit::Refused, "4 refused"),
        ];
        for (exit, phrase) in meanings {
            assert!(EXIT_CODES.contains(phrase), "{EXIT_CODES} lacks {phrase:?}");
            assert_eq!(
                phrase.split(' ').next(),
                Some(exit.code().to_string().as_str())
            );
        }
    }
}
