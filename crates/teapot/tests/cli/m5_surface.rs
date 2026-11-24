//! CLI surface tables of the M5 commands, one block per bone (bn-2qw2,
//! notes/m5-layout.md; bn-bn9y owns this file after the layout).
//!
//! `snapshots.rs` has one table per check (`STRUCTURAL_ONLY`, `NOT_RUN`,
//! `EXAMPLE_EXITS`, `FIXTURES`, `SHOWS_CAPTURED`, `NO_CAPTURED`,
//! `ESCAPE_TESTED_IN`) and one test that must see real output of every
//! command. In M4 every command bone added rows to those shared tables. In
//! M5 a command bone writes one [`Surface`] in its own test module
//! (`pub const SURFACE: Surface = Surface { .. Surface::EMPTY }` in
//! `scan.rs`, `findings.rs`, ...) and adds one line under its slot in
//! [`SURFACES`]; `snapshots.rs` reads every surface through the functions
//! below, so no M5 bone edits `snapshots.rs`.
//!
//! The checks here:
//!
//! - every M5 command has exactly one owning surface, and every row of a
//!   surface names one of its own commands
//!   ([`every_m5_command_has_one_surface_and_rows_name_its_commands`]);
//! - every `"teapot ..."` line the M5 engine sources can print as `Next:`
//!   or `Fix:` is in a surface's printed tables, and each template names a
//!   test file that runs it
//!   ([`every_next_and_fix_line_of_the_m5_commands_is_tabled`]). bn-bn9y
//!   runs the `printed_as_is` rows against the testbed, as `m4_surface.rs`
//!   does.

use serde_json::Value;
use teapot_api::commands::all;
use teapot_api::registry::CommandInfo;

/// `snapshots.rs`' `Validated::case` on its lab: runs `args`, checks the
/// exit is one of `exits` and the output against the schema, returns the
/// envelope.
pub type Case<'a> = dyn FnMut(&[&str], &[i32]) -> Value + 'a;

/// CLI lines (`teapot` left out) run in order before an example.
pub type Setup = &'static [&'static [&'static str]];

/// What one bone's commands need from the shared CLI checks.
#[derive(Clone, Copy)]
pub struct Surface {
    /// The bone, for messages.
    pub bone: &'static str,
    /// The commands this bone owns (`scan.start`, ...). Every other field
    /// may name only these.
    pub commands: &'static [&'static str],
    /// As `snapshots.rs`' `STRUCTURAL_ONLY`: command, why no real output
    /// can be produced in a test.
    pub structural_only: &'static [(&'static str, &'static str)],
    /// As `NOT_RUN`: command, where its help examples run instead.
    pub not_run: &'static [(&'static str, &'static str)],
    /// As `EXAMPLE_EXITS`: an example line, the exit it makes offline.
    pub example_exits: &'static [(&'static str, i32)],
    /// Command, the CLI lines (`teapot` left out) run before each of its
    /// examples in a fresh scratch project.
    pub fixtures: &'static [(&'static str, Setup)],
    /// As `SHOWS_CAPTURED`.
    pub shows_captured: &'static [&'static str],
    /// As `NO_CAPTURED`: command, why it prints no byte a peer sent.
    pub no_captured: &'static [(&'static str, &'static str)],
    /// As `ESCAPE_TESTED_IN`: command, the test that runs it on hostile
    /// bytes.
    pub escape_tested_in: &'static [(&'static str, &'static str)],
    /// Real output checked against the schema in a scratch project with no
    /// engine: called with `case(args, exits)`, which is `snapshots.rs`'
    /// `Validated::case` on its lab.
    pub real_output: fn(&mut Case<'_>),
    /// Printed `Next:`/`Fix:` lines with no variable part, and their exit
    /// when run as printed against the testbed (bn-bn9y runs them).
    pub printed_as_is: &'static [(&'static str, i32)],
    /// Printed lines with a variable part (`{}`), and the test file (under
    /// `crates/`) that runs them with real values.
    pub printed_templates: &'static [(&'static str, &'static str)],
    /// `"teapot ..."` literals that are never printed as a command line,
    /// and what they are.
    pub not_printed: &'static [(&'static str, &'static str)],
}

const fn no_real_output(_case: &mut Case<'_>) {}

impl Surface {
    /// A surface with nothing in it; a bone starts from `..Surface::EMPTY`.
    pub const EMPTY: Self = Self {
        bone: "",
        commands: &[],
        structural_only: &[],
        not_run: &[],
        example_exits: &[],
        fixtures: &[],
        shows_captured: &[],
        no_captured: &[],
        escape_tested_in: &[],
        real_output: no_real_output,
        printed_as_is: &[],
        printed_templates: &[],
        not_printed: &[],
    };
}

/// Every M5 command bone's surface.
pub const SURFACES: &[&Surface] = &[
    // M5 (notes/m5-layout.md): each bone adds its line directly under its own
    // slot (`&crate::scan::SURFACE,`).
    // bn-2324: checks list|show (`checks.rs`).
    &crate::checks::SURFACE,
    // bn-2abw: findings list|show|dismiss (`findings.rs`).
    &crate::findings::SURFACE,
    // bn-2zjr: findings export (`findings_export.rs`).
    &crate::findings_export::SURFACE,
    // bn-29js: findings repro (`findings_repro.rs`).
    &crate::findings_repro::SURFACE,
    // bn-1nu2: findings fix|reopen (`findings_state.rs`).
    &crate::findings_state::SURFACE,
    // bn-1ae3: leads list|show|dismiss|promote (`leads.rs`).
    &crate::leads::SURFACE,
    // bn-8gw9: scan start|status|stop (`scan.rs`).
    &crate::scan::SURFACE,
    // bn-1hcj: fuzz start|status|results|stop (`fuzz.rs`).
    &crate::fuzz::SURFACE,
    // bn-31fz: flows race (`flows_race.rs`).
    &crate::flows_race::SURFACE,
    // bn-ouj1: flows minimise (`flows_minimise.rs`).
    &crate::flows_minimise::SURFACE,
];

/// The nouns whose every command is an M5 command.
const M5_NOUNS: &[&str] = &["scan", "checks", "findings", "leads", "fuzz"];

/// M5 commands under an older noun.
const M5_COMMANDS: &[&str] = &["flows.race", "flows.minimise"];

/// Whether `name` is an M5 command.
pub fn is_m5(name: &str) -> bool {
    let noun = name.split('.').next().unwrap_or_default();
    M5_NOUNS.contains(&noun) || M5_COMMANDS.contains(&name)
}

/// The M5 and M6 rows consumed by the shared CLI tests.
fn shared_surfaces() -> impl Iterator<Item = &'static Surface> {
    SURFACES.iter().chain(crate::m6_surface::SURFACES).copied()
}

/// Every surface's `structural_only` rows.
pub fn structural_only() -> impl Iterator<Item = &'static (&'static str, &'static str)> {
    shared_surfaces().flat_map(|s| s.structural_only.iter())
}

/// Every surface's `not_run` rows.
pub fn not_run() -> impl Iterator<Item = &'static (&'static str, &'static str)> {
    shared_surfaces().flat_map(|s| s.not_run.iter())
}

/// The exit `line` makes offline, if a surface names it.
pub fn example_exit(line: &str) -> Option<i32> {
    shared_surfaces()
        .flat_map(|s| s.example_exits.iter())
        .find(|(l, _)| *l == line)
        .map(|(_, c)| *c)
}

/// The setup lines of `command`'s examples, if a surface names them.
pub fn fixtures(command: &str) -> Setup {
    shared_surfaces()
        .flat_map(|s| s.fixtures.iter())
        .find(|(n, _)| *n == command)
        .map_or(&[][..], |(_, f)| *f)
}

/// Every surface's `shows_captured` rows.
pub fn shows_captured() -> impl Iterator<Item = &'static &'static str> {
    shared_surfaces().flat_map(|s| s.shows_captured.iter())
}

/// Every surface's `no_captured` rows.
pub fn no_captured() -> impl Iterator<Item = &'static (&'static str, &'static str)> {
    shared_surfaces().flat_map(|s| s.no_captured.iter())
}

/// Every surface's `escape_tested_in` rows.
pub fn escape_tested_in() -> impl Iterator<Item = &'static (&'static str, &'static str)> {
    shared_surfaces().flat_map(|s| s.escape_tested_in.iter())
}

/// Runs every surface's real-output cases through `case`.
pub fn real_output(case: &mut Case<'_>) {
    for s in shared_surfaces() {
        (s.real_output)(case);
    }
}

#[test]
fn the_empty_surface_runs_and_lists_nothing() {
    let e = Surface::EMPTY;
    let mut calls = 0;
    (e.real_output)(&mut |_, _| {
        calls += 1;
        Value::Null
    });
    assert_eq!(calls, 0);
    assert!(e.bone.is_empty() && e.commands.is_empty() && e.fixtures.is_empty());
    assert!(e.printed_as_is.is_empty() && e.printed_templates.is_empty());
}

#[test]
fn every_m5_command_has_one_surface_and_rows_name_its_commands() {
    let infos: Vec<CommandInfo> = all().expect("registry");
    let mut owner: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for s in SURFACES {
        assert!(!s.bone.is_empty(), "a surface names no bone");
        for c in s.commands {
            assert!(is_m5(c), "{}: {c} is not an M5 command", s.bone);
            assert!(
                infos.iter().any(|i| i.name() == *c),
                "{}: {c} is not registered",
                s.bone
            );
            if let Some(other) = owner.insert(c, s.bone) {
                panic!("{c} has two surfaces: {other} and {}", s.bone);
            }
        }
        let named = s
            .structural_only
            .iter()
            .chain(s.not_run)
            .chain(s.no_captured)
            .chain(s.escape_tested_in)
            .map(|(n, _)| *n)
            .chain(s.fixtures.iter().map(|(n, _)| *n))
            .chain(s.shows_captured.iter().copied());
        for n in named {
            assert!(
                s.commands.contains(&n),
                "{}: a row names {n}, which is not one of its commands",
                s.bone
            );
        }
        for (line, _) in s.example_exits {
            let info = teapot_api::commands::guide::command_of(&infos, line)
                .unwrap_or_else(|| panic!("{}: {line} runs no command", s.bone));
            assert!(
                s.commands.iter().any(|c| *c == info.name()),
                "{}: {line} is another bone's example",
                s.bone
            );
        }
    }
    let unowned: Vec<&str> = infos
        .iter()
        .map(CommandInfo::name)
        .filter(|n| is_m5(n) && !owner.contains_key(n))
        .collect();
    assert!(
        unowned.is_empty(),
        "{unowned:?} are M5 commands with no surface: add the bone's SURFACE to SURFACES"
    );
}

/// The engine sources of the M5 commands and what they call (under
/// `crates/teapot-engine/src`).
const M5_SOURCES: &[&str] = &[
    "commands/checks.rs",
    "commands/findings.rs",
    "commands/findings_export.rs",
    "commands/findings_repro.rs",
    "commands/flows_minimise.rs",
    "commands/flows_race.rs",
    "commands/fuzz.rs",
    "commands/leads.rs",
    "commands/scan.rs",
    "checks",
    "findings",
    "fuzz",
    "leads",
    "minimise",
    "race",
    "scan",
];

#[test]
fn every_next_and_fix_line_of_the_m5_commands_is_tabled() {
    let infos = all().expect("registry");
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for s in M5_SOURCES {
        crate::m4_surface::sources(&crates.join("teapot-engine/src").join(s), &mut files);
    }
    let mut printed = std::collections::BTreeSet::new();
    for f in &files {
        let text = std::fs::read_to_string(f).expect("source");
        printed.extend(crate::m4_surface::printed_in(&text, &infos));
    }
    let mut tabled = std::collections::BTreeSet::new();
    for s in SURFACES {
        tabled.extend(s.printed_as_is.iter().map(|(l, _)| (*l).to_owned()));
        tabled.extend(s.printed_templates.iter().map(|(l, _)| (*l).to_owned()));
        tabled.extend(s.not_printed.iter().map(|(l, _)| (*l).to_owned()));
    }
    let missing: Vec<&String> = printed.difference(&tabled).collect();
    let stale: Vec<&String> = tabled.difference(&printed).collect();
    assert!(
        missing.is_empty() && stale.is_empty(),
        "printed but in no surface: {missing:#?}\nin a surface but printed nowhere: {stale:#?}"
    );
    for s in SURFACES {
        for (line, file) in s.printed_templates {
            assert!(!line.contains('<'), "{line}: a placeholder does not run");
            let fixed = line.split("{}").next().unwrap_or(line).trim_end();
            let text = std::fs::read_to_string(crates.join(file)).expect("test file");
            assert!(text.contains(fixed), "{file} does not run `{fixed}`");
        }
    }
}

/// The snapshot files of the CLI tests.
fn snapshot_exists(name: &str) -> bool {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/cli/snapshots")
        .join(format!("{name}.snap"))
        .is_file()
}

/// Every registered M5 command has a help snapshot, a schema snapshot (both
/// made by `snapshots.rs` for the whole registry) and a text and a JSON
/// output snapshot, made by a step of a guide recipe (`m5_guide.rs`: the row
/// whose snapshot is named after the command, `scan.start`,
/// `findings.export`, ...). The set of commands is the registry's, so a new
/// M5 command fails this test until a recipe runs it and snapshots it.
#[test]
fn every_m5_command_has_help_schema_text_and_json_snapshots() {
    let infos: Vec<CommandInfo> = all().expect("registry");
    let mut missing = Vec::new();
    let mut seen = 0;
    for info in infos.iter().filter(|i| is_m5(i.name())) {
        seen += 1;
        let name = info.name();
        for file in [
            format!("cli__snapshots__help-{name}"),
            format!("cli__snapshots__schema-{name}"),
            format!("cli__m5_guide__{name}-text"),
            format!("cli__m5_guide__{name}-json"),
        ] {
            if !snapshot_exists(&file) {
                missing.push(file);
            }
        }
    }
    assert!(seen >= 20, "{seen} M5 commands in the registry");
    assert!(missing.is_empty(), "no snapshot: {missing:#?}");
}
