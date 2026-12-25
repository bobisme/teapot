//! Argument and result types of each M1 command, one file per noun. Handlers are
//! in `teapot-engine::commands`.
//!
//! [`all`] is the list of command declarations the `teapot` binary builds its
//! clap tree from, with no engine running (bn-1qi). Each command bone adds one
//! line per command to [`ALL`], in the block that names its bone, so merges do
//! not touch the same hunk (layout rule 7).

// M4 (notes/m4-layout.md, bn-1d7b): authz_compare, authz_matrix, crawl, jobs,
// macros, macros_check, macros_record, macros_run, macros_verify, params,
// sessions, sessions_capture, sessions_check, sitemap; owners in each file.
// M5 (notes/m5-layout.md, bn-2qw2): checks, findings, findings_export,
// findings_repro, flows_minimise, flows_race, fuzz, leads, scan; owners in
// each file.
pub mod authz_compare;
pub mod authz_matrix;
pub mod browser;
// bn-32o40: browser visit.
pub mod browser_visit;
pub mod ca;
pub mod checks;
pub mod clearances;
pub mod clients;
pub mod config;
pub mod crawl;
pub mod debug;
pub mod decode;
pub mod doctor;
pub mod findings;
pub mod findings_export;
pub mod findings_repro;
pub mod flows;
pub mod flows_annotate;
pub mod flows_diff;
pub mod flows_import;
pub mod flows_minimise;
pub mod flows_race;
pub mod flows_replay;
pub mod flows_values;
pub mod fuzz;
pub mod guide;
pub mod hosts;
pub mod intercept;
pub mod jobs;
pub mod leads;
pub mod lua_eval;
pub mod macros;
pub mod macros_check;
pub mod macros_record;
pub mod macros_run;
pub mod macros_verify;
pub mod params;
pub mod pass;
pub mod projects;
pub mod proxy;
pub mod requests;
pub mod rules;
pub mod run;
pub mod runs;
pub mod scan;
pub mod schema;
pub mod scope;
pub mod scope_suggest;
pub mod script_commands;
pub mod scripts;
pub mod scripts_check;
pub mod scripts_new;
pub mod scripts_trust;
pub mod sessions;
pub mod sessions_capture;
pub mod sessions_check;
pub mod sitemap;
pub mod stop;
// bn-1645: token decode (later token bones add their own files).
pub mod token;
// bn-1hvi: token attack.
pub mod token_attack;
// bn-1r3d: token crack.
pub mod token_crack;
// bn-2znx: token edit|sign.
pub mod token_edit;
pub mod upstream;
pub mod version;

use crate::registry::{CommandInfo, RegistryError};

/// Describes one command: `CommandInfo::of::<K>` or
/// `CommandInfo::of_streaming::<K>`.
pub type Describe = fn() -> Result<CommandInfo, RegistryError>;

/// Every public command, in no particular order (the CLI sorts them).
///
/// Add a line such as `CommandInfo::of::<flows::FlowsList>,` (or
/// `CommandInfo::of_streaming::<flows::FlowsTail>,`) in your bone's block.
pub const ALL: &[Describe] = &[
    // bn-6vy: proxy start|stop|status, proxy capture resume, version.
    CommandInfo::of_streaming::<proxy::ProxyStart>,
    CommandInfo::of::<proxy::ProxyStop>,
    CommandInfo::of::<proxy::ProxyStatusCommand>,
    CommandInfo::of::<proxy::ProxyCaptureResume>,
    CommandInfo::of::<version::Version>,
    // bn-2sh: pass attach|show|detach|check, hosts add|remove|list|suggest.
    CommandInfo::of::<pass::PassAttach>,
    CommandInfo::of::<pass::PassShow>,
    CommandInfo::of::<pass::PassDetach>,
    CommandInfo::of::<pass::PassCheck>,
    CommandInfo::of::<hosts::HostsAdd>,
    CommandInfo::of::<hosts::HostsRemove>,
    CommandInfo::of::<hosts::HostsList>,
    CommandInfo::of::<hosts::HostsSuggest>,
    // bn-p77: ca show|export|install|regenerate.
    CommandInfo::of::<ca::CaShow>,
    CommandInfo::of::<ca::CaExport>,
    CommandInfo::of::<ca::CaInstall>,
    CommandInfo::of::<ca::CaRegenerate>,
    CommandInfo::of::<ca::CaRemoval>,
    // bn-30v: flows list|show|tail|export.
    CommandInfo::of::<flows::FlowsList>,
    CommandInfo::of::<flows::FlowsShow>,
    CommandInfo::of_streaming::<flows::FlowsTail>,
    CommandInfo::of::<flows::FlowsExport>,
    // bn-lxs: config list|get|set|unset|path|reload, projects init|list|show|remove|backup|verify.
    CommandInfo::of::<config::ConfigList>,
    CommandInfo::of::<config::ConfigGet>,
    CommandInfo::of::<config::ConfigSet>,
    CommandInfo::of::<config::ConfigUnset>,
    CommandInfo::of::<config::ConfigPath>,
    CommandInfo::of::<config::ConfigReload>,
    // bn-3pxd: config keys.
    CommandInfo::of::<config::ConfigKeys>,
    CommandInfo::of::<projects::ProjectsInit>,
    CommandInfo::of::<projects::ProjectsList>,
    CommandInfo::of::<projects::ProjectsShow>,
    CommandInfo::of::<projects::ProjectsRemove>,
    CommandInfo::of::<projects::ProjectsBackup>,
    CommandInfo::of::<projects::ProjectsVerify>,
    // bn-1a5: browser, run.
    CommandInfo::of_streaming::<browser::Browser>,
    // bn-3rgp: browser approve.
    CommandInfo::of::<browser::BrowserApprove>,
    // bn-32o40: browser visit.
    CommandInfo::of::<browser_visit::BrowserVisitCommand>,
    CommandInfo::of::<run::Run>,
    // bn-2sw: doctor.
    CommandInfo::of::<doctor::Doctor>,
    // bn-2nv: guide, schema.
    CommandInfo::of::<guide::Guide>,
    CommandInfo::of::<schema::Schema>,
    // M2 (notes/m2-layout.md): each bone adds its lines directly under its own slot.
    // bn-3hf: scope add|remove|list|clear.
    CommandInfo::of::<scope::ScopeAdd>,
    CommandInfo::of::<scope::ScopeRemove>,
    CommandInfo::of::<scope::ScopeList>,
    CommandInfo::of::<scope::ScopeClear>,
    // bn-1ih: stop, resume.
    CommandInfo::of::<stop::StopCommand>,
    CommandInfo::of::<stop::ResumeCommand>,
    // bn-21q: flows replay.
    CommandInfo::of::<flows_replay::FlowsReplay>,
    // bn-2tc: requests send.
    CommandInfo::of::<requests::RequestsSend>,
    // bn-1gah: requests lookup.
    CommandInfo::of::<requests::RequestsLookup>,
    // bn-u4h5: current accounting snapshot across referenced work.
    CommandInfo::of::<runs::RunsShow>,
    // bn-1w9: flows diff.
    CommandInfo::of::<flows_diff::FlowsDiff>,
    // bn-2bn: intercept rules add|list|remove, intercept on|off, intercept queue list|resume|drop.
    CommandInfo::of::<intercept::InterceptRulesAdd>,
    CommandInfo::of::<intercept::InterceptRulesList>,
    CommandInfo::of::<intercept::InterceptRulesRemove>,
    CommandInfo::of::<intercept::InterceptOn>,
    CommandInfo::of::<intercept::InterceptOff>,
    CommandInfo::of::<intercept::InterceptStatusCommand>,
    CommandInfo::of::<intercept::QueueList>,
    CommandInfo::of::<intercept::QueueShow>,
    CommandInfo::of::<intercept::QueueResume>,
    CommandInfo::of::<intercept::QueueDrop>,
    // bn-2us: rules add|list|remove|toggle|approve|revoke.
    CommandInfo::of::<rules::RulesAdd>,
    CommandInfo::of::<rules::RulesList>,
    CommandInfo::of::<rules::RulesRemove>,
    CommandInfo::of::<rules::RulesToggle>,
    CommandInfo::of::<rules::RulesApprove>,
    CommandInfo::of::<rules::RulesRevoke>,
    // bn-3g0: decode, encode.
    CommandInfo::of::<decode::Decode>,
    CommandInfo::of::<decode::Encode>,
    // bn-2p7: flows import.
    CommandInfo::of::<flows_import::FlowsImport>,
    // bn-pfv: flows tag|note|delete.
    CommandInfo::of::<flows_annotate::FlowsTag>,
    CommandInfo::of::<flows_annotate::FlowsNote>,
    CommandInfo::of::<flows_annotate::FlowsDelete>,
    // bn-24ts: flows values.
    CommandInfo::of::<flows_values::FlowsValues>,
    // bn-1nb: clients (provisional).
    CommandInfo::of_streaming::<clients::ClientsAttach>,
    CommandInfo::of::<clients::ClientsSelect>,
    CommandInfo::of::<clients::ClientsList>,
    // M3 (notes/m3-layout.md): each bone adds its lines directly under its own slot.
    // bn-3j1u: scripts list|reload|run.
    CommandInfo::of::<scripts::ScriptsList>,
    CommandInfo::of::<scripts::ScriptsReload>,
    CommandInfo::of::<scripts::ScriptsRun>,
    // bn-26nu: scripts check.
    CommandInfo::of::<scripts_check::ScriptsCheck>,
    // bn-2wv9: scripts new.
    CommandInfo::of::<scripts_new::ScriptsNew>,
    // bn-1s43: scripts trust|untrust.
    // (bn-2o5i: the first form of scripts trust|untrust|approvals.)
    CommandInfo::of::<scripts_trust::ScriptsTrust>,
    CommandInfo::of::<scripts_trust::ScriptsUntrust>,
    CommandInfo::of::<scripts_trust::ScriptsApprovals>,
    // bn-hnd4: lua eval.
    CommandInfo::of::<lua_eval::LuaEval>,
    // bn-1wd5: scope suggest.
    CommandInfo::of::<scope_suggest::ScopeSuggest>,
    // bn-6keo: script commands (Lua-defined commands are not here: they live in the engine).
    CommandInfo::of::<script_commands::CommandsList>,
    // M4 (notes/m4-layout.md): each bone adds its lines directly under its own slot.
    // bn-19mi: jobs list|stop.
    CommandInfo::of::<jobs::JobsList>,
    // bn-186x: referenced job Hallpass accounting.
    CommandInfo::of::<jobs::JobsLookup>,
    CommandInfo::of::<jobs::JobsShow>,
    CommandInfo::of::<jobs::JobsStop>,
    // bn-ybs6: sitemap show.
    CommandInfo::of::<sitemap::SitemapShow>,
    // bn-9y70: params list.
    CommandInfo::of::<params::ParamsList>,
    // bn-4rt6: sessions create|list|show|use|remove.
    CommandInfo::of::<sessions::SessionsCreate>,
    CommandInfo::of::<sessions::SessionsList>,
    CommandInfo::of::<sessions::SessionsShow>,
    CommandInfo::of::<sessions::SessionsSet>,
    CommandInfo::of::<sessions::SessionsUse>,
    CommandInfo::of::<sessions::SessionsRemove>,
    // bn-17hn: sessions capture.
    CommandInfo::of::<sessions_capture::SessionsCapture>,
    // bn-2pcb: sessions check.
    CommandInfo::of::<sessions_check::SessionsCheck>,
    // bn-k64x: sessions resume.
    CommandInfo::of::<sessions::SessionsResume>,
    // bn-yur1: authz compare.
    CommandInfo::of::<authz_compare::AuthzCompare>,
    // bn-10kq: authz matrix.
    CommandInfo::of::<authz_matrix::AuthzMatrixCommand>,
    // bn-2mm2: macros list|show|remove.
    CommandInfo::of::<macros::MacrosList>,
    CommandInfo::of::<macros::MacrosShow>,
    CommandInfo::of::<macros::MacrosRemove>,
    // bn-1752: macros record|stop|create.
    CommandInfo::of::<macros_record::MacrosRecord>,
    CommandInfo::of::<macros_record::MacrosStop>,
    CommandInfo::of::<macros_record::MacrosCreate>,
    // bn-211n: macros check.
    CommandInfo::of::<macros_check::MacrosCheck>,
    // bn-3v8u: macros run.
    CommandInfo::of::<macros_run::MacrosRun>,
    // bn-1ocx: macros verify.
    CommandInfo::of::<macros_verify::MacrosVerify>,
    // bn-32p3: crawl start|status|stop.
    CommandInfo::of::<crawl::CrawlStart>,
    CommandInfo::of::<crawl::CrawlStatus>,
    CommandInfo::of::<crawl::CrawlStop>,
    // M5 (notes/m5-layout.md): each bone adds its lines directly under its own slot.
    // bn-2324: checks list|show.
    CommandInfo::of::<checks::ChecksList>,
    CommandInfo::of::<checks::ChecksShow>,
    // bn-2abw: findings list|show|dismiss.
    CommandInfo::of::<findings::FindingsList>,
    CommandInfo::of::<findings::FindingsShow>,
    CommandInfo::of::<findings::FindingsDismiss>,
    // bn-2zjr: findings export.
    CommandInfo::of::<findings_export::FindingsExport>,
    // bn-29js: findings repro.
    CommandInfo::of::<findings_repro::FindingsRepro>,
    // bn-1nu2: findings fix|reopen.
    CommandInfo::of::<findings::FindingsFix>,
    CommandInfo::of::<findings::FindingsReopen>,
    // bn-1ae3: leads list|show|dismiss|promote.
    CommandInfo::of::<leads::LeadsList>,
    CommandInfo::of::<leads::LeadsStatus>,
    CommandInfo::of::<leads::LeadsShow>,
    CommandInfo::of::<leads::LeadsDismiss>,
    CommandInfo::of::<leads::LeadsPromote>,
    // bn-8gw9: scan start|status|stop.
    CommandInfo::of::<scan::ScanStart>,
    CommandInfo::of::<scan::ScanStatus>,
    CommandInfo::of::<scan::ScanStop>,
    // bn-1hcj: fuzz start|status|results|stop.
    CommandInfo::of::<fuzz::FuzzStart>,
    CommandInfo::of::<fuzz::FuzzStatus>,
    CommandInfo::of::<fuzz::FuzzResultsCommand>,
    CommandInfo::of::<fuzz::FuzzStop>,
    // bn-31fz: flows race.
    CommandInfo::of::<flows_race::FlowsRace>,
    // bn-ouj1: flows minimise.
    CommandInfo::of::<flows_minimise::FlowsMinimise>,
    // M6.5 (notes/m6-5-layout.md): register each command under its own slot.
    // bn-3hnr: api import.
    CommandInfo::of::<api_import::ApiImport>,
    // bn-2u1k: api infer.
    CommandInfo::of::<api_infer::ApiInfer>,
    // bn-3907: api diff.
    CommandInfo::of::<api_diff::ApiDiff>,
    // bn-2bvs: params discover.
    CommandInfo::of::<params_discover::ParamsDiscover>,
    // bn-1m2s: discovery results, if a command is needed.
    // bn-1645: token decode.
    CommandInfo::of::<token::TokenDecode>,
    // bn-2znx: token edit|sign.
    CommandInfo::of::<token_edit::TokenEdit>,
    CommandInfo::of::<token_edit::TokenSign>,
    // bn-1r3d: token crack.
    CommandInfo::of::<token_crack::TokenCrack>,
    // bn-1hvi: token attack.
    CommandInfo::of::<token_attack::TokenAttack>,
    // bn-i3c1: baselines save|list|show|export|import.
    CommandInfo::of::<baselines::BaselinesSave>,
    CommandInfo::of::<baselines::BaselinesList>,
    CommandInfo::of::<baselines::BaselinesShow>,
    CommandInfo::of::<baselines::BaselinesExport>,
    CommandInfo::of::<baselines::BaselinesImport>,
    // bn-3rkk: baselines diff.
    CommandInfo::of::<baselines_diff::BaselinesDiff>,
    // bn-1wcr: proxy setup.
    CommandInfo::of::<proxy_setup::ProxySetupCommand>,
    // bn-2id7: proxy qr.
    CommandInfo::of::<proxy_qr::ProxyQrCommand>,
    // bn-2zg9: upstream override list|clear.
    CommandInfo::of::<upstream_override::UpstreamOverrideList>,
    CommandInfo::of::<upstream_override::UpstreamOverrideClear>,
    // M7 (plan 9.10): bn-2c0uw: templates list.
    CommandInfo::of::<templates::TemplatesList>,
    // M7 (plan 9.12): bn-a4rr: oob status|mint|poll|show|export.
    CommandInfo::of::<oob::OobStatus>,
    CommandInfo::of::<oob::OobMint>,
    CommandInfo::of::<oob::OobPoll>,
    CommandInfo::of::<oob::OobShow>,
    CommandInfo::of::<oob::OobExport>,
    // M6 (notes/m6-layout.md): register each command under its own slot.
    // bn-2m4t: exact-host clearance revocation.
    CommandInfo::of::<clearances::ClearancesDrop>,
    // bn-nfl4: clearance listing with the recorded ALPN offer.
    CommandInfo::of::<clearances::ClearancesList>,
    CommandInfo::of::<clearances::ClearancesShow>,
    // bn-2je8: WebSocket command declarations and handlers.
    CommandInfo::of::<flows_ws::FlowsWsList>,
    CommandInfo::of::<flows_ws::FlowsWsShow>,
    CommandInfo::of::<flows_ws::FlowsWsSend>,
    CommandInfo::of::<intercept_ws::WsRulesAdd>,
    CommandInfo::of::<intercept_ws::WsRulesList>,
    CommandInfo::of::<intercept_ws::WsRulesRemove>,
    CommandInfo::of::<intercept_ws::WsQueueList>,
    CommandInfo::of::<intercept_ws::WsQueueShow>,
    CommandInfo::of::<intercept_ws::WsForward>,
    CommandInfo::of::<intercept_ws::WsDrop>,
    CommandInfo::of::<intercept_ws::WsEdit>,
    // bn-3pxi: Loopback demo.
    CommandInfo::of::<demo::Demo>,
    // bn-2fg4: per-host upstream backend.
    CommandInfo::of::<upstream::UpstreamBackendList>,
    CommandInfo::of::<upstream::UpstreamBackendSet>,
    CommandInfo::of::<upstream::UpstreamBackendUnset>,
];

/// The descriptions of every public command.
///
/// # Errors
///
/// [`RegistryError`] if a declaration breaks a registry rule. The tests below
/// check every declaration, so this is a programming error.
pub fn all() -> Result<Vec<CommandInfo>, RegistryError> {
    ALL.iter().map(|describe| describe()).collect()
}

/// The built-in commands as the line grammar reads them, built once.
fn catalog() -> Option<&'static crate::registry::argv::Catalog> {
    static CATALOG: std::sync::OnceLock<Option<crate::registry::argv::Catalog>> =
        std::sync::OnceLock::new();
    CATALOG
        .get_or_init(|| {
            all()
                .ok()
                .and_then(|all| crate::registry::argv::Catalog::new(all, Vec::new()).ok())
        })
        .as_ref()
}

/// bn-3o32: the command-line `words` of a `teapot` call (no program name)
/// parsed as a registered command and printed from the arguments as the
/// audit log records them: a value its declared class records as a
/// reference is left out and the line is marked redacted. `globals` may
/// change the global flags first (the launcher's `--no-enforce`). `None`
/// when the words are no registered command.
pub(crate) fn line_of_words(
    words: &[String],
    globals: impl FnOnce(&mut crate::registry::argv::GlobalFlags),
) -> Option<crate::registry::CommandLine> {
    line_of_words_known(words, globals, &crate::registry::Known::EMPTY)
}

/// [`line_of_words`] recorded with the project's names `known` (bn-1fva).
fn line_of_words_known(
    words: &[String],
    globals: impl FnOnce(&mut crate::registry::argv::GlobalFlags),
    known: &crate::registry::Known,
) -> Option<crate::registry::CommandLine> {
    use crate::registry::CommandLine;
    let len = words.iter().map(|w| w.len() + 1).sum();
    let parsed = catalog()?.parse(&crate::registry::argv::Word::from_args(words), len);
    let (line, mut flags) = match parsed {
        Ok(parsed) => {
            let (line, redacted, held) =
                crate::registry::recorded_line(parsed.info, &parsed.args, false, known);
            (
                CommandLine::from_call_held(line, redacted, held),
                parsed.globals,
            )
        }
        // Words that are all global flags are the TUI's own line (`teapot
        // --project DIR`): no command, no argument.
        Err(_) => (CommandLine::fixed("teapot"), only_globals(words)?),
    };
    globals(&mut flags);
    Some(with_globals(line, &flags))
}

/// The global flags `words` are, when every word is one; `None` for any
/// other word.
fn only_globals(words: &[String]) -> Option<crate::registry::argv::GlobalFlags> {
    use crate::registry::argv::{GlobalFlags, global_flag};
    let mut flags = GlobalFlags::default();
    let mut it = words.iter();
    while let Some(word) = it.next() {
        let long = word.strip_prefix("--")?;
        let (long, inline) = long
            .split_once('=')
            .map_or((long, None), |(l, v)| (l, Some(v.to_owned())));
        let flag = global_flag(long)?;
        let value = if flag.takes_value {
            Some(inline.or_else(|| it.next().cloned())?)
        } else {
            None
        };
        let value = value.unwrap_or_default();
        match flag.id {
            "project" => flags.project = Some(value),
            "pass" => flags.pass = Some(value),
            "enforce" => flags.enforce = Some(true),
            "no_enforce" => flags.enforce = flags.enforce.or(Some(false)),
            "lock_policy" => flags.lock_policy = true,
            "format" => flags.format = Some(value),
            "json" => flags.json = true,
            "no_color" => flags.no_color = true,
            "quiet" => flags.quiet = true,
            "yes" => flags.yes = true,
            "dry_run" => flags.dry_run = true,
            "raw" => flags.raw = true,
            "no_header" => flags.no_header = true,
            "fields" => flags.fields = value.split(',').map(str::to_owned).collect(),
            "client" => flags.client = Some(value),
            _ => return None,
        }
    }
    Some(flags)
}

/// `line` with the global flags `g` after it; a value is recorded as a
/// filter value.
fn with_globals(
    mut line: crate::registry::CommandLine,
    g: &crate::registry::argv::GlobalFlags,
) -> crate::registry::CommandLine {
    use crate::registry::ArgClass;
    for (flag, value) in [
        ("--project {}", &g.project),
        ("--pass {}", &g.pass),
        ("--format {}", &g.format),
        ("--client {}", &g.client),
    ] {
        if let Some(value) = value {
            line = line.with_tail_classed(flag, &[(ArgClass::Filter, value)]);
        }
    }
    let flags = [
        (g.json, "--json"),
        (g.no_color, "--no-color"),
        (g.quiet, "--quiet"),
        (g.yes, "--yes"),
        (g.dry_run, "--dry-run"),
        (g.raw, "--raw"),
        (g.no_header, "--no-header"),
        (g.lock_policy, "--lock-policy"),
        (g.enforce == Some(true), "--enforce"),
        (g.enforce == Some(false), "--no-enforce"),
    ];
    for (on, flag) in flags {
        if on {
            line = line.with_tail(flag);
        }
    }
    let fields = g.fields.join(",");
    if !fields.is_empty() {
        line = line.with_tail_classed("--fields {}", &[(ArgClass::Filter, &fields)]);
    }
    line
}

/// [`line_of_words`] for a line of text (a stored follow-up).
pub(crate) fn line_of_text(text: &str) -> Option<crate::registry::CommandLine> {
    line_of_text_known(text, &crate::registry::Known::EMPTY)
}

/// [`line_of_text`] recorded with the project's names `known` (bn-1fva:
/// a stored line checked when it is read).
pub(crate) fn line_of_text_known(
    text: &str,
    known: &crate::registry::Known,
) -> Option<crate::registry::CommandLine> {
    let words = crate::registry::argv::split(text).ok()?;
    let words: Vec<String> = words.into_iter().map(|w| w.text).collect();
    // The program name is `teapot`, not a word of the command.
    line_of_words_known(words.get(1..)?, |_| {}, known)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// bn-13yf round 10: the record of every registered command keeps no
    /// text of an argument of no class. Each such argument gets a marker
    /// (alone, in a list, as an object value); its record holds no marker
    /// byte and says the size. A word of the argument's fixed choice set is
    /// the one text kept.
    #[test]
    fn no_unclassed_string_argument_of_any_command_is_recorded_as_text() {
        use crate::registry::ValueType;
        use serde_json::json;
        const MARK: &str = "OPAQUE13YFGUARD";
        let mut infos = all().expect("declarations are valid");
        infos.extend(debug::all().expect("debug declarations are valid"));
        let mut checked = 0;
        for info in &infos {
            for arg in info.args() {
                if arg.secret || arg.redaction.is_some() {
                    continue;
                }
                if let ValueType::Choice(set) = &arg.value {
                    assert!(!set.iter().any(|w| w == MARK));
                }
                for given in [json!(MARK), json!([MARK, "x"]), json!({ "k": MARK })] {
                    let row = info.for_record(&json!({ arg.name.clone(): given }));
                    let text = row.to_string();
                    assert!(
                        !text.contains(MARK) && !text.contains("OPAQUE"),
                        "{} {}: {text}",
                        info.name(),
                        arg.name
                    );
                    assert!(
                        text.contains("[REDACTED 15 bytes]"),
                        "{} {}: {text}",
                        info.name(),
                        arg.name
                    );
                }
                checked += 1;
            }
        }
        assert!(checked > 50, "{checked}");
    }

    /// bn-1fva: the [`Kept`](crate::registry::Kept) classes keep a typed
    /// text only when the project holds it as a name. With the marker known
    /// as a session and as a check id, the record of every argument of no
    /// class keeps it only where the argument's class is a session or check
    /// class (every `session` and `sessions` argument by its name, `scan
    /// start --checks`); every other argument still records its size. With
    /// nothing known, no argument keeps it (the guard above).
    #[test]
    fn a_typed_text_is_kept_only_by_a_kept_class_that_knows_it() {
        use crate::registry::{Kept, Known, ValueType};
        use serde_json::json;
        const MARK: &str = "OPAQUE1FVAGUARD";
        let known = Known::default()
            .with_sessions([teapot_core::session::SessionName::new(MARK).expect("a name")])
            .with_checks([MARK.to_owned()]);
        let mut infos = all().expect("declarations are valid");
        infos.extend(debug::all().expect("debug declarations are valid"));
        let mut kept = Vec::new();
        let mut checked = 0;
        for info in &infos {
            for arg in info.args() {
                if arg.secret || arg.redaction.is_some() {
                    continue;
                }
                if let ValueType::Choice(set) = &arg.value {
                    assert!(!set.iter().any(|w| w == MARK));
                }
                // One rule for every session argument, from its name.
                match arg.name.as_str() {
                    "session" => assert_eq!(arg.kept, Some(Kept::Session), "{}", info.name()),
                    "sessions" => {
                        assert_eq!(arg.kept, Some(Kept::SessionList), "{}", info.name());
                    }
                    _ => {}
                }
                let row = info.for_record_known(&json!({ arg.name.clone(): MARK }), &known);
                let text = row.to_string();
                let keeps = matches!(
                    arg.kept,
                    Some(Kept::Session | Kept::SessionList | Kept::CheckIds)
                );
                if keeps {
                    assert_eq!(row[&arg.name], MARK, "{} {}: {text}", info.name(), arg.name);
                    kept.push(format!("{} {}", info.name(), arg.name));
                } else {
                    assert!(
                        !text.contains(MARK) && text.contains("[REDACTED 15 bytes]"),
                        "{} {}: {text}",
                        info.name(),
                        arg.name
                    );
                }
                // Text the project does not hold is its size, whatever the class.
                let other =
                    info.for_record_known(&json!({ arg.name.clone(): "OPAQUEOTHER1" }), &known);
                assert!(
                    !other.to_string().contains("OPAQUEOTHER1"),
                    "{} {}: {other}",
                    info.name(),
                    arg.name
                );
                checked += 1;
            }
        }
        assert!(checked > 50, "{checked}");
        assert!(kept.contains(&"scan.start session".to_owned()), "{kept:?}");
        assert!(kept.contains(&"scan.start checks".to_owned()), "{kept:?}");
        assert!(kept.contains(&"crawl.start session".to_owned()), "{kept:?}");
    }

    /// bn-1fva: each [`Kept`](crate::registry::Kept) class element by
    /// element: a known name as the store writes it, anything else its size.
    #[test]
    fn kept_classes_keep_known_names_and_size_the_rest() {
        use serde_json::json;
        let info = CommandInfo::of::<scan::ScanStart>().expect("scan start");
        let known = crate::registry::Known::default()
            .with_sessions(
                ["alice", "bob"]
                    .map(|n| teapot_core::session::SessionName::new(n).expect("a name")),
            )
            .with_checks(["xss.reflected".to_owned(), "sqli.error".to_owned()]);
        let row = |args: serde_json::Value| info.for_record_known(&args, &known);
        // A session the project has, and the reserved words.
        assert_eq!(row(json!({"session": "alice"}))["session"], "alice");
        assert_eq!(row(json!({"session": "anon"}))["session"], "anon");
        assert_eq!(row(json!({"session": "none"}))["session"], "none");
        // A valid name the project does not have, an invalid one, a case
        // variant and a list given where one name goes: the size.
        for typed in ["carol", "hunter2!", "Alice", "alice,bob", "Bearer abc", ""] {
            assert_eq!(
                row(json!({"session": typed}))["session"],
                format!("[REDACTED {} bytes]", typed.len()),
                "{typed}"
            );
        }
        // Without the store's names, a session is its size too.
        assert_eq!(
            info.for_record(&json!({"session": "alice"}))["session"],
            "[REDACTED 5 bytes]"
        );
        // `--sessions`: element by element.
        assert_eq!(
            row(json!({"sessions": "alice,anon,s3cr3t"}))["sessions"],
            "alice,anon,[REDACTED 6 bytes]"
        );
        // `--checks`: a registered id or a family above one is kept; an
        // unknown element, a prefix that is not a family and spaced words
        // are their size.
        assert_eq!(
            row(json!({"checks": "xss.reflected,sqli"}))["checks"],
            "xss.reflected,sqli"
        );
        assert_eq!(
            row(json!({"checks": "xss,tok3n-value,xs, sqli,xss.reflected.x"}))["checks"],
            "xss,[REDACTED 11 bytes],[REDACTED 2 bytes],[REDACTED 5 bytes],[REDACTED 15 bytes]"
        );
        assert_eq!(
            info.for_record(&json!({"checks": "xss"}))["checks"],
            "[REDACTED 3 bytes]"
        );
        // `--points`: the fixed classes.
        assert_eq!(
            row(json!({"points": "query,body,secret"}))["points"],
            "query,body,[REDACTED 6 bytes]"
        );
        // The fixed words of `--macro-each` and `--fail-on`.
        assert_eq!(
            row(json!({"macro_each": "request"}))["macro_each"],
            "request"
        );
        assert_eq!(row(json!({"fail_on": "high"}))["fail_on"], "high");
        assert_eq!(
            row(json!({"fail_on": "hihg"}))["fail_on"],
            "[REDACTED 4 bytes]"
        );
        // `--ref`, `--run` and `--macro` stay size-only.
        let free = row(json!({"ref": "alice", "run": "alice", "macro": "alice"}));
        for key in ["ref", "run", "macro"] {
            assert_eq!(free[key], "[REDACTED 5 bytes]", "{key}");
        }
    }

    /// bn-1fva: `--points` keeps exactly the classes the scan takes.
    #[test]
    fn the_point_words_are_the_point_classes() {
        let classes: Vec<&str> = teapot_core::points::PointClass::ALL
            .iter()
            .map(|c| c.as_str())
            .collect();
        assert_eq!(scan::POINT_CLASSES, classes.as_slice());
    }

    /// bn-1fva: a derived line naming a session the project has and its
    /// registered checks is stored (not held); with nothing known, or a name
    /// the project does not have, it is held.
    #[test]
    fn a_line_with_known_names_is_not_held() {
        use crate::registry::{Known, call_command, call_command_known};
        let known = Known::default()
            .with_sessions([teapot_core::session::SessionName::new("alice").expect("a name")])
            .with_checks(["xss.reflected".to_owned()]);
        let args = scan::ScanStartArgs {
            target: Some("http://app.test/a".to_owned()),
            checks: Some("xss".to_owned()),
            session: Some("alice".to_owned()),
            profile: Some("thorough".to_owned()),
            ..Default::default()
        };
        let line = call_command_known::<scan::ScanStart>(&args, &known).expect("a line");
        assert!(!line.is_unstored(), "{line}");
        assert_eq!(
            serde_json::to_value(&line).expect("json"),
            serde_json::json!(line.as_str())
        );
        assert!(
            line.contains("--session alice") && line.contains("--checks xss"),
            "{line}"
        );
        let held = call_command::<scan::ScanStart>(&args).expect("a line");
        assert!(held.is_unstored() && !held.is_redacted(), "{held}");
        for session in ["carol", "Alice"] {
            let other = scan::ScanStartArgs {
                session: Some(session.to_owned()),
                ..args.clone()
            };
            let line = call_command_known::<scan::ScanStart>(&other, &known).expect("a line");
            assert!(line.is_unstored(), "{line}");
            assert_eq!(
                serde_json::to_value(&line).expect("json"),
                serde_json::Value::Null
            );
        }
    }

    /// bn-1fva (review th-j02b72): a line read from storage that holds
    /// text of no class is unverified: null even in the person's reply,
    /// never runnable, until it is checked against the project's names now.
    /// It comes back only when they record it to exactly its stored text.
    #[test]
    fn a_stored_line_with_typed_text_is_checked_against_the_names_when_read() {
        use crate::registry::{CommandLine, Known, envelope::for_person};
        let alice = || {
            Known::default()
                .with_sessions([teapot_core::session::SessionName::new("alice").expect("a name")])
                .with_checks(["xss.reflected".to_owned()])
        };
        let read = |text: &str| -> CommandLine {
            serde_json::from_value(serde_json::json!(text)).expect("a line")
        };
        let stored = "teapot scan start http://app.test/a --checks xss --session alice --yes";
        let line = read(stored);
        assert!(line.is_unverified() && line.is_unstored(), "{line}");
        assert_eq!(
            for_person(|| serde_json::to_value(&line)).expect("json"),
            serde_json::Value::Null
        );
        assert_eq!(line.clone().runnable(), (None, false));
        // Checked with the names the project has now: it comes back.
        let verified = line.clone().verify(&alice()).expect("verified");
        assert!(!verified.is_unstored(), "{verified}");
        assert_eq!(verified.as_str(), stored);
        assert_eq!(
            serde_json::to_value(&verified).expect("json"),
            serde_json::json!(stored)
        );
        // The session removed, or nothing known: dropped.
        assert!(line.clone().verify(&Known::EMPTY).is_none());
        let bob = Known::default()
            .with_sessions([teapot_core::session::SessionName::new("bob").expect("a name")])
            .with_checks(["xss.reflected".to_owned()]);
        assert!(line.verify(&bob).is_none());
        // Typed text no rule keeps, an invalid session, a credential word: dropped.
        for tampered in [
            "teapot scan start http://app.test/a --session alice --ref OPAQUE1fva --yes",
            "teapot scan start http://app.test/a --session 'hunter2!' --yes",
            "teapot scan start http://app.test/a --checks 'xss,OPAQUE1fva' --yes",
            "teapot scan start http://app.test/a --ref 'Authorization: Bearer OPAQUE1fva' --yes",
        ] {
            let line = read(tampered);
            assert!(line.is_unstored(), "{tampered}");
            let shown = for_person(|| serde_json::to_value(&line)).expect("json");
            assert_eq!(shown, serde_json::Value::Null, "{tampered}");
            assert!(line.clone().verify(&alice()).is_none(), "{tampered}");
            assert_eq!(line.runnable_known(&alice()).0, None, "{tampered}");
        }
        // A line with no typed text needs no check.
        let plain = read("teapot scan start http://app.test/a --profile thorough --yes");
        assert!(!plain.is_unverified() && !plain.is_unstored(), "{plain}");
    }

    #[test]
    fn every_declaration_is_valid_and_names_are_unique() {
        let mut infos = all().expect("declarations are valid");
        infos.extend(debug::all().expect("debug declarations are valid"));
        let mut names: Vec<&str> = infos.iter().map(CommandInfo::name).collect();
        names.sort_unstable();
        let before = names.len();
        names.dedup();
        assert_eq!(before, names.len(), "duplicate command names");
    }

    /// bn-u4h5: every job command that accepts `--run` also exposes the
    /// referenced-job key that the shared preflight validates before a dry
    /// run can return a plan.
    #[test]
    fn every_run_capable_job_declares_ref_and_run() {
        let infos = all().expect("declarations are valid");
        for name in [
            "crawl.start",
            "scan.start",
            "fuzz.start",
            "flows.race",
            "authz.compare",
        ] {
            let info = infos
                .iter()
                .find(|info| info.name() == name)
                .unwrap_or_else(|| panic!("missing {name}"));
            for argument in ["ref", "run"] {
                let arg = info
                    .arg(argument)
                    .unwrap_or_else(|| panic!("{name} must declare {argument}"));
                assert_eq!(arg.long, argument, "{name} --{argument}");
            }
        }
    }

    /// bn-37b2: argument names that can carry a header, a cookie, a body, a
    /// URL or a point value.
    const CARRYING: &[&str] = &[
        "header",
        "headers",
        "cookie",
        "cookies",
        "body",
        "data",
        "request",
        "response",
        "set",
        "value",
        "values",
        "url",
        "urls",
        "target",
        "targets",
        "origin",
        "add_origin",
        "remove_origin",
        "seed",
        "seeds",
        // bn-3o32: a flow filter can hold a URL or a credential term.
        "filter",
        "payload",
        "payloads",
        "with",
        // bn-4j5i: the words of a rule (`rules add`) and of a command line
        // (`run --`, `scripts run FILE --`).
        "args",
        "command",
    ];

    /// bn-37b2: every argument with a carrying name says how it is recorded
    /// (a [`Redaction`](crate::registry::Redaction) class, `Kept` when it
    /// holds an id or a source name) or is a secret, so a new command must
    /// decide and the audit log never holds a typed credential by default.
    #[test]
    fn every_argument_that_can_carry_a_request_part_declares_how_it_is_recorded() {
        let mut infos = all().expect("declarations are valid");
        infos.extend(debug::all().expect("debug declarations are valid"));
        let mut undecided = Vec::new();
        let mut decided = 0;
        for info in &infos {
            for arg in info.args() {
                // bn-4j5i: words after `--` are free text, whatever the
                // argument is called.
                let trailing = info
                    .spec()
                    .args
                    .iter()
                    .any(|hint| hint.name == arg.name && hint.trailing);
                if arg.kind == crate::registry::ArgKind::Switch
                    || !(trailing || CARRYING.contains(&arg.name.as_str()))
                {
                    continue;
                }
                if arg.secret || arg.redaction.is_some() {
                    decided += 1;
                } else {
                    undecided.push(format!("{} --{}", info.name(), arg.long));
                }
            }
        }
        assert!(
            undecided.is_empty(),
            "declare a Redaction class (ArgHint::redact) or Secret for: {undecided:?}"
        );
        // Not vacuous: the walk saw the arguments this test exists for.
        assert!(decided >= 40, "only {decided} carrying arguments seen");
    }

    /// bn-3mhv: an argument the completion hints call a file or a directory
    /// says how the CLI makes it absolute for an engine
    /// ([`PathForm`](crate::registry::PathForm)): a new path argument without
    /// it would fail with `absolute-path-needed` whenever an engine runs.
    #[test]
    fn every_path_argument_declares_how_the_cli_resolves_it() {
        use crate::registry::{PathForm, ValueHint};
        let mut infos = all().expect("declarations are valid");
        infos.extend(debug::all().expect("debug declarations are valid"));
        let mut undeclared = Vec::new();
        let mut seen = 0;
        for info in &infos {
            for hint in info.spec().args {
                match (hint.hint, hint.path) {
                    (ValueHint::FilePath | ValueHint::DirPath, None) => {
                        undeclared.push(format!("{} {}", info.name(), hint.name));
                    }
                    (_, Some(_)) => seen += 1,
                    _ => {}
                }
            }
        }
        assert!(
            undeclared.is_empty(),
            "give each a PathForm (ArgHint::path), so the CLI resolves it: {undeclared:?}"
        );
        // Not vacuous: the files of the export, import, fuzz and send
        // commands are among them.
        assert!(seen >= 15, "only {seen} path arguments seen");
        let named = |command: &str, arg: &str| {
            infos
                .iter()
                .find(|i| i.name() == command)
                .and_then(|i| i.spec().args.iter().find(|h| h.name == arg))
                .and_then(|h| h.path)
        };
        assert_eq!(named("findings.export", "output"), Some(PathForm::File));
        assert_eq!(named("flows.import", "file"), Some(PathForm::File));
        assert_eq!(
            named("fuzz.start", "payloads"),
            Some(PathForm::PayloadSource)
        );
        assert_eq!(named("requests.send", "body"), Some(PathForm::AtFile));
        assert_eq!(named("api.import", "file"), Some(PathForm::FileOrUrl));
    }

    /// bn-3mhv: every argument marked as a path is made absolute by the
    /// resolver the CLI and the TUI use, in the forms it names, and a value
    /// that is not a path in its form is left as it is.
    #[test]
    fn every_marked_path_argument_is_resolved_against_the_callers_directory() {
        use crate::registry::{PathForm, resolve_paths};
        use serde_json::{Value, json};
        use std::path::Path;
        let cwd = Path::new("/work/here");
        // (a path in the form, what it becomes, a value that stays)
        let sample = |form: PathForm| -> (&str, &str, &str) {
            match form {
                PathForm::File => ("out.md", "/work/here/out.md", "/abs/out.md"),
                PathForm::FileOrStdin => ("req.txt", "/work/here/req.txt", "-"),
                PathForm::AtFile => ("@body.bin", "@/work/here/body.bin", "plain text"),
                PathForm::SetAtFile => ("json:a=@v.txt", "json:a=@/work/here/v.txt", "json:a=text"),
                PathForm::PayloadSource => ("words.txt", "/work/here/words.txt", "range:1-3"),
                PathForm::NameOrFile => ("./s.lua", "/work/here/./s.lua", "orders"),
                PathForm::FileOrUrl => (
                    "openapi.yaml",
                    "/work/here/openapi.yaml",
                    "https://api.example.test/openapi.json",
                ),
            }
        };
        let mut infos = all().expect("declarations are valid");
        infos.extend(debug::all().expect("debug declarations are valid"));
        let mut checked = 0;
        for info in &infos {
            for hint in info.spec().args {
                let Some(form) = hint.path else { continue };
                let (given, resolved, kept) = sample(form);
                for (value, want) in [(given, resolved), (kept, kept)] {
                    // A value, and a list of one (a repeatable argument).
                    for shape in [json!(value), json!([value])] {
                        let mut args = json!({ hint.name: shape });
                        resolve_paths(info.spec(), &mut args, cwd);
                        let got = match &args[hint.name] {
                            Value::Array(items) => items[0].clone(),
                            one => one.clone(),
                        };
                        assert_eq!(
                            got,
                            json!(want),
                            "{} {} ({form:?}): {value}",
                            info.name(),
                            hint.name
                        );
                    }
                }
                checked += 1;
            }
        }
        assert!(checked >= 15, "only {checked} path arguments resolved");
    }

    /// bn-4j5i: `rules add` records its words by the rule's kind and keeps
    /// the kind, the filter, the name and the target; `run --` keeps the
    /// program and references every later word; `scripts run` references
    /// each word it hands the file. Only the record: the stored rule and
    /// what the command runs keep the values.
    #[test]
    fn rule_and_command_line_rows_keep_names_and_reference_values() {
        use crate::registry::reference;
        use serde_json::json;
        let add = CommandInfo::of::<rules::RulesAdd>().expect("rules add");
        let row = add.for_record(&json!({
            "kind": "set-header",
            "filter": "host:app.example.test",
            "args": ["Authorization: Bearer T1"],
            "name": "auth",
        }));
        assert_eq!(
            row,
            json!({
                "kind": "set-header",
                "filter": "host:app.example.test",
                "args": [{"name": "Authorization", "value": reference("Bearer T1")}],
                // bn-13yf round 10: the rule's name has no class: its size.
                "name": "[REDACTED 4 bytes]",
            })
        );
        let row = add.for_record(&json!({
            "kind": "replace", "filter": "-", "args": ["T2", "T3"], "target": "headers"
        }));
        assert_eq!(
            row,
            json!({
                "kind": "replace", "filter": "-",
                "args": [reference("T2"), reference("T3")], "target": "headers"
            })
        );
        let run = CommandInfo::of::<run::Run>().expect("run");
        let row = run.for_record(&json!({"command": ["curl", "-u", "bob:T4"]}));
        assert_eq!(
            row,
            json!({"command": ["curl", reference("-u"), reference("bob:T4")]})
        );
        let scripts = CommandInfo::of::<scripts::ScriptsRun>().expect("scripts run");
        let row = scripts.for_record(&json!({"file": "/w/probe.lua", "args": ["T5"]}));
        // bn-13yf round 10: the file has no class: its size.
        assert_eq!(
            row,
            json!({"file": "[REDACTED 12 bytes]", "args": [reference("T5")]})
        );
    }

    /// bn-37b2: the families with no inline header or body record their
    /// sources and ids as given, and a URL target as a URL is recorded.
    #[test]
    fn fuzz_and_race_rows_keep_sources_and_ids_and_lose_url_credentials() {
        use serde_json::json;
        let fuzz = CommandInfo::of::<fuzz::FuzzStart>().expect("fuzz start");
        let row = fuzz.for_record(&json!({
            "target": "https://u:pw9@app.example.test/a?token=T9&q=1",
            "payloads": ["list:common-paths", "range:1-9", "./words.txt"],
            "at": ["query:q"]
        }));
        assert_eq!(
            row,
            json!({
                "target": "https://app.example.test/a?token=[REDACTED]&q=1",
                "payloads": ["list:common-paths", "range:1-9", "./words.txt"],
                // bn-13yf round 10: an injection point has no class: its size.
                "at": ["[REDACTED 7 bytes]"]
            })
        );
        let race = CommandInfo::of::<flows_race::FlowsRace>().expect("flows race");
        let row = race.for_record(&json!({"flow": "412", "with": ["413", "414"]}));
        // bn-13yf round 10: the flow has no class: its size; `with` is kept.
        assert_eq!(
            row,
            json!({"flow": "[REDACTED 3 bytes]", "with": ["413", "414"]})
        );
    }
}

// M6 (notes/m6-layout.md): ownership in each module.
pub mod demo;
pub mod flows_ws;
pub mod intercept_ws;

// M6.5 (notes/m6-5-layout.md): ownership in each module.
// bn-3hnr: api import.
pub mod api_import;
// bn-2u1k: api infer.
pub mod api_infer;
// bn-3907: api diff.
pub mod api_diff;
// bn-i3c1: baselines save|list|show|export|import.
pub mod baselines;
// bn-3rkk: baselines diff.
pub mod baselines_diff;
// bn-2bvs: params discover.
pub mod params_discover;
// bn-1wcr: proxy setup.
pub mod proxy_setup;
// bn-2id7: proxy qr.
pub mod proxy_qr;
// bn-2zg9: upstream override list|clear.
pub mod upstream_override;
// bn-a4rr (plan 9.12): oob status|mint|poll|show|export.
pub mod oob;
// bn-2c0uw (plan 9.10): templates list.
pub mod templates;
