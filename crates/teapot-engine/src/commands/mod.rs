//! Command handlers, one file per noun, registered into the `teapot-api`
//! registry. Argument and result types are in `teapot-api::commands`.
//!
//! Owner: bn-1qi (registration). Each command bone adds one registration line for
//! its noun here and nothing else.
//!
//! Two registries are built from these handlers:
//!
//! - The engine's own, for every command, with the engine as context. bn-1kw
//!   (`engine.rs`) builds it at start-up; its list goes here beside
//!   [`OFFLINE`]: [`ENGINE`], with `crate::engine::EngineCtx` as context.
//! - [`offline_registry`], for the commands that run offline
//!   (`CommandSpec::runs_offline`: read-only ones, and mutating ones declared
//!   `.offline()`), with [`Offline`] as context.
//!   The `teapot` binary runs it in its own process when no engine is running
//!   for the project (plan 5.1), so recorded projects stay inspectable.

// M4 (notes/m4-layout.md, bn-1d7b): one handler file per new types file in
// `teapot_api::commands`, same name and owner.
// M5 (notes/m5-layout.md, bn-2qw2): the same for checks, findings,
// findings_export, findings_repro, flows_minimise, flows_race, fuzz, leads,
// scan.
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
// bn-wyh7: flows replay --macro NAME --step N.
pub mod flows_replay_macro;
pub mod flows_values;
pub mod fuzz;
pub mod hosts;
pub mod intercept;
pub mod jobs;
pub mod leads;
pub mod lua_eval;
pub mod macro_step;
pub mod macros;
pub mod macros_check;
pub mod macros_record;
pub mod macros_run;
pub mod macros_verify;
pub mod moved;
pub mod params;
pub mod pass;
pub mod projects;
pub mod proxy;
pub mod requests;
// bn-1gah: requests send --ref and requests lookup.
pub mod requests_ref;
pub mod rules;
pub mod run;
pub mod runs;
pub mod scan;
pub mod scope;
pub mod scope_suggest;
pub mod script_commands;
pub mod scripts;
pub mod scripts_check;
pub mod scripts_new;
pub mod scripts_trust;
pub mod session_flag;
pub mod sessions;
pub mod sessions_capture;
pub mod sessions_check;
pub mod sitemap;
// bn-2ydc8: one read snapshot for the store reads of a page.
pub(crate) mod snapshot;
pub mod stop;
// bn-1645: token decode (later token bones add their own files).
pub mod token;
// bn-1r3d: token crack.
// bn-2c0uw: templates list.
pub mod templates;
pub mod token_crack;
// bn-1hvi: token attack.
pub mod token_attack;
// bn-2znx: token edit|sign.
pub mod token_edit;
// bn-2r2w: token edit|sign --apply.
pub mod token_apply;
pub mod upstream;
pub(crate) mod writer;

use std::path::PathBuf;
use std::sync::Arc;

use teapot_api::registry::{AuditLog, Registry, RegistryError};

use crate::engine::EngineCtx;

/// bn-1fva: what the record may keep of a call's typed names.
///
/// [`teapot_api::registry::Known`]: the sessions the session store holds
/// and the ids of the registered checks, read now. A derived line built with
/// it ([`teapot_api::registry::call_command_known`]) is stored when every
/// typed name on it is one of these; any other typed text keeps it held.
#[must_use]
pub fn known_names(ctx: &EngineCtx) -> teapot_api::registry::Known {
    let registry = ctx.checks.registry(&ctx.lua.scripts());
    teapot_api::registry::Known::default()
        .with_sessions(ctx.sessions.sessions().names())
        .with_checks(registry.running().map(|e| e.check.id.clone()))
}

/// The context of handlers the CLI runs in its own process when no engine runs.
///
/// Read-only commands run against the project opened read-only, and
/// `.offline()` mutating commands against the project files. Offline mutating
/// commands are audited by the middleware [`offline_registry`] adds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Offline {
    /// The project directory from `--project`, or `None` to look it up from
    /// the working directory. bn-2my adds the read-only store handle beside it.
    pub project: Option<PathBuf>,
}

impl Offline {
    /// A context for the given project directory.
    #[must_use]
    pub const fn new(project: Option<PathBuf>) -> Self {
        Self { project }
    }
}

/// Registers one handler: `Registry::<Offline>::register::<K>` or
/// `Registry::<Offline>::register_streaming::<K>`.
pub type Register<C> = fn(&mut Registry<C>) -> Result<(), RegistryError>;

/// The handlers that run with no engine.
///
/// Add one line per command that runs offline, such as `Registry::register::<teapot_api::commands::flows::FlowsList>,`,
/// in your bone's block. The handler implements `Handler<Offline>`.
pub const OFFLINE: &[Register<Offline>] = &[
    // bn-6vy: proxy status (reports "not running"), proxy stop (nothing to stop), version.
    Registry::register::<teapot_api::commands::proxy::ProxyStatusCommand>,
    Registry::register::<teapot_api::commands::proxy::ProxyStop>,
    Registry::register::<teapot_api::commands::version::Version>,
    // bn-2sh: pass attach|show|detach|check, hosts add|remove|list|suggest (the mutating ones are `.offline()`).
    Registry::register::<teapot_api::commands::pass::PassAttach>,
    Registry::register::<teapot_api::commands::pass::PassShow>,
    Registry::register::<teapot_api::commands::pass::PassDetach>,
    Registry::register::<teapot_api::commands::pass::PassCheck>,
    Registry::register::<teapot_api::commands::hosts::HostsAdd>,
    Registry::register::<teapot_api::commands::hosts::HostsRemove>,
    Registry::register::<teapot_api::commands::hosts::HostsList>,
    Registry::register::<teapot_api::commands::hosts::HostsSuggest>,
    // bn-p77: ca show|export|install|regenerate (regenerate is `.offline()`).
    Registry::register::<teapot_api::commands::ca::CaShow>,
    Registry::register::<teapot_api::commands::ca::CaExport>,
    Registry::register::<teapot_api::commands::ca::CaInstall>,
    Registry::register::<teapot_api::commands::ca::CaRegenerate>,
    Registry::register::<teapot_api::commands::ca::CaRemoval>,
    // bn-30v: flows list, flows show, flows export; flows tail answers that it needs an engine
    // (bn-gg3q: `needs_engine`, so no handler).
    Registry::register::<teapot_api::commands::flows::FlowsList>,
    Registry::register::<teapot_api::commands::flows::FlowsShow>,
    Registry::register_streaming_engine_only::<teapot_api::commands::flows::FlowsTail>,
    Registry::register::<teapot_api::commands::flows::FlowsExport>,
    // bn-lxs: config list|get|set|unset|path|reload, projects init|list|show|remove|backup|verify.
    Registry::register::<teapot_api::commands::config::ConfigList>,
    Registry::register::<teapot_api::commands::config::ConfigGet>,
    Registry::register::<teapot_api::commands::config::ConfigSet>,
    Registry::register::<teapot_api::commands::config::ConfigUnset>,
    Registry::register::<teapot_api::commands::config::ConfigPath>,
    Registry::register::<teapot_api::commands::config::ConfigReload>,
    // bn-3pxd: config keys.
    Registry::register::<teapot_api::commands::config::ConfigKeys>,
    Registry::register::<teapot_api::commands::projects::ProjectsInit>,
    Registry::register::<teapot_api::commands::projects::ProjectsList>,
    Registry::register::<teapot_api::commands::projects::ProjectsShow>,
    Registry::register::<teapot_api::commands::projects::ProjectsRemove>,
    Registry::register::<teapot_api::commands::projects::ProjectsBackup>,
    Registry::register::<teapot_api::commands::projects::ProjectsVerify>,
    // bn-2sw: doctor.
    Registry::register::<teapot_api::commands::doctor::Doctor>,
    // bn-2nv: guide, schema (the same handler in every context).
    Registry::register::<teapot_api::commands::guide::Guide>,
    Registry::register::<teapot_api::commands::schema::Schema>,
    // M2 (notes/m2-layout.md): each bone adds its lines directly under its own slot. Offline-capable commands only.
    // bn-3hf: scope add|remove|list|clear.
    Registry::register::<teapot_api::commands::scope::ScopeAdd>,
    Registry::register::<teapot_api::commands::scope::ScopeRemove>,
    Registry::register::<teapot_api::commands::scope::ScopeList>,
    Registry::register::<teapot_api::commands::scope::ScopeClear>,
    // bn-1ih: stop, resume.
    Registry::register::<teapot_api::commands::stop::StopCommand>,
    Registry::register::<teapot_api::commands::stop::ResumeCommand>,
    // bn-21q: flows replay.
    // bn-2tc: requests send.
    // bn-1gah: requests lookup (read-only: the store alone).
    Registry::register::<teapot_api::commands::requests::RequestsLookup>,
    // bn-u4h5: current accounting snapshot across referenced work.
    Registry::register::<teapot_api::commands::runs::RunsShow>,
    // bn-1w9: flows diff.
    Registry::register::<teapot_api::commands::flows_diff::FlowsDiff>,
    // bn-2bn: intercept rules add|list|remove, intercept on|off, intercept queue list|resume|drop.
    Registry::register::<teapot_api::commands::intercept::InterceptRulesAdd>,
    Registry::register::<teapot_api::commands::intercept::InterceptRulesList>,
    Registry::register::<teapot_api::commands::intercept::InterceptRulesRemove>,
    Registry::register::<teapot_api::commands::intercept::InterceptOn>,
    Registry::register::<teapot_api::commands::intercept::InterceptOff>,
    Registry::register::<teapot_api::commands::intercept::InterceptStatusCommand>,
    Registry::register::<teapot_api::commands::intercept::QueueList>,
    Registry::register_engine_only::<teapot_api::commands::intercept::QueueShow>,
    // bn-152oa: resume and drop need an engine (`needs_engine`), as show does.
    Registry::register_engine_only::<teapot_api::commands::intercept::QueueResume>,
    Registry::register_engine_only::<teapot_api::commands::intercept::QueueDrop>,
    // bn-2us: rules add|list|remove|toggle|approve|revoke.
    Registry::register::<teapot_api::commands::rules::RulesAdd>,
    Registry::register::<teapot_api::commands::rules::RulesList>,
    Registry::register::<teapot_api::commands::rules::RulesRemove>,
    Registry::register::<teapot_api::commands::rules::RulesToggle>,
    Registry::register::<teapot_api::commands::rules::RulesApprove>,
    Registry::register::<teapot_api::commands::rules::RulesRevoke>,
    // bn-3rgp: browser approve (`.offline()`).
    Registry::register::<teapot_api::commands::browser::BrowserApprove>,
    // bn-3g0: decode, encode.
    Registry::register::<teapot_api::commands::decode::Decode>,
    Registry::register::<teapot_api::commands::decode::Encode>,
    // bn-2p7: flows import.
    Registry::register::<teapot_api::commands::flows_import::FlowsImport>,
    // bn-pfv: flows tag|note|delete.
    Registry::register::<teapot_api::commands::flows_annotate::FlowsTag>,
    Registry::register::<teapot_api::commands::flows_annotate::FlowsNote>,
    Registry::register::<teapot_api::commands::flows_annotate::FlowsDelete>,
    // bn-24ts: flows values.
    Registry::register::<teapot_api::commands::flows_values::FlowsValues>,
    // bn-1nb: clients (provisional).
    // bn-gg3q: attach and select need an engine (`needs_engine`).
    Registry::register_streaming_engine_only::<teapot_api::commands::clients::ClientsAttach>,
    Registry::register_engine_only::<teapot_api::commands::clients::ClientsSelect>,
    Registry::register::<teapot_api::commands::clients::ClientsList>,
    // M3 (notes/m3-layout.md): each bone adds its lines directly under its own slot.
    // bn-3j1u: scripts list|reload|run.
    Registry::register::<teapot_api::commands::scripts::ScriptsList>,
    // bn-26nu: scripts check.
    Registry::register::<teapot_api::commands::scripts_check::ScriptsCheck>,
    // bn-2wv9: scripts new.
    Registry::register::<teapot_api::commands::scripts_new::ScriptsNew>,
    // bn-1s43: scripts trust|untrust.
    // (bn-2o5i: the first form of scripts trust|untrust|approvals.)
    Registry::register::<teapot_api::commands::scripts_trust::ScriptsTrust>,
    Registry::register::<teapot_api::commands::scripts_trust::ScriptsUntrust>,
    Registry::register::<teapot_api::commands::scripts_trust::ScriptsApprovals>,
    // bn-hnd4: lua eval.
    // bn-1wd5: scope suggest.
    Registry::register::<teapot_api::commands::scope_suggest::ScopeSuggest>,
    // bn-6keo: script commands.
    Registry::register::<teapot_api::commands::script_commands::CommandsList>,
    // M4 (notes/m4-layout.md): each bone adds its lines directly under its own
    // slot; commands that need an engine (crawl, compare, run, verify,
    // capture, check, record) are not registered here.
    // bn-19mi: jobs list (offline from the store), jobs stop (`.offline()`: with no engine no job runs).
    Registry::register::<teapot_api::commands::jobs::JobsList>,
    Registry::register::<teapot_api::commands::jobs::JobsLookup>,
    Registry::register::<teapot_api::commands::jobs::JobsShow>,
    Registry::register::<teapot_api::commands::jobs::JobsStop>,
    // bn-ybs6: sitemap show.
    Registry::register::<teapot_api::commands::sitemap::SitemapShow>,
    // bn-9y70: params list.
    Registry::register::<teapot_api::commands::params::ParamsList>,
    // bn-4rt6: sessions create|list|show|use|remove.
    Registry::register::<teapot_api::commands::sessions::SessionsCreate>,
    Registry::register::<teapot_api::commands::sessions::SessionsList>,
    Registry::register::<teapot_api::commands::sessions::SessionsShow>,
    Registry::register::<teapot_api::commands::sessions::SessionsSet>,
    Registry::register::<teapot_api::commands::sessions::SessionsUse>,
    Registry::register::<teapot_api::commands::sessions::SessionsRemove>,
    // bn-17hn: sessions capture --from (if it runs offline).
    Registry::register::<teapot_api::commands::sessions_capture::SessionsCapture>,
    // bn-2pcb: sessions check (needs an engine: no line).
    // bn-k64x: sessions resume.
    Registry::register::<teapot_api::commands::sessions::SessionsResume>,
    // bn-yur1: authz compare (needs an engine: no line).
    // bn-10kq: authz matrix.
    Registry::register::<teapot_api::commands::authz_matrix::AuthzMatrixCommand>,
    // bn-2mm2: macros list|show|remove.
    Registry::register::<teapot_api::commands::macros::MacrosList>,
    Registry::register::<teapot_api::commands::macros::MacrosShow>,
    Registry::register::<teapot_api::commands::macros::MacrosRemove>,
    // bn-1752: macros create --from.
    Registry::register::<teapot_api::commands::macros_record::MacrosCreate>,
    // bn-211n: macros check.
    Registry::register::<teapot_api::commands::macros_check::MacrosCheck>,
    // bn-3v8u: macros run (needs an engine: no line).
    // bn-1ocx: macros verify (needs an engine: no line).
    // bn-32p3: crawl status (from the store, if offline).
    Registry::register::<teapot_api::commands::crawl::CrawlStatus>,
    // M5 (notes/m5-layout.md): each bone adds its lines directly under its own
    // slot; a command that needs an engine has no line here (say so).
    // bn-2324: checks list|show (from the scripts on disk).
    Registry::register::<teapot_api::commands::checks::ChecksList>,
    Registry::register::<teapot_api::commands::checks::ChecksShow>,
    // bn-2abw: findings list|show|dismiss (dismiss is `.offline()`).
    Registry::register::<teapot_api::commands::findings::FindingsList>,
    Registry::register::<teapot_api::commands::findings::FindingsShow>,
    Registry::register::<teapot_api::commands::findings::FindingsDismiss>,
    // bn-2zjr: findings export.
    Registry::register::<teapot_api::commands::findings_export::FindingsExport>,
    // bn-29js: findings repro (without --verify).
    Registry::register::<teapot_api::commands::findings_repro::FindingsRepro>,
    // bn-1nu2: findings fix|reopen (`.offline()`).
    Registry::register::<teapot_api::commands::findings::FindingsFix>,
    Registry::register::<teapot_api::commands::findings::FindingsReopen>,
    // bn-1ae3: leads list|show|dismiss (dismiss is `.offline()`); promote needs
    // an engine: no line.
    Registry::register::<teapot_api::commands::leads::LeadsList>,
    Registry::register::<teapot_api::commands::leads::LeadsStatus>,
    Registry::register::<teapot_api::commands::leads::LeadsShow>,
    Registry::register::<teapot_api::commands::leads::LeadsDismiss>,
    // bn-8gw9: scan status (from the store).
    Registry::register::<teapot_api::commands::scan::ScanStatus>,
    // bn-1hcj: fuzz status|results (from the store).
    Registry::register::<teapot_api::commands::fuzz::FuzzStatus>,
    Registry::register::<teapot_api::commands::fuzz::FuzzResultsCommand>,
    // bn-31fz: flows race (needs an engine: no line).
    // bn-ouj1: flows minimise (needs an engine: no line).
    // M6.5 (notes/m6-5-layout.md): a line under your slot only if your
    // command runs offline.
    // bn-3hnr: api import.
    Registry::register::<teapot_api::commands::api_import::ApiImport>,
    // bn-2u1k: api infer.
    Registry::register::<teapot_api::commands::api_infer::ApiInfer>,
    // bn-3907: api diff.
    Registry::register::<teapot_api::commands::api_diff::ApiDiff>,
    // bn-1m2s: discovery results.
    // bn-1645: token decode.
    Registry::register::<teapot_api::commands::token::TokenDecode>,
    // bn-2znx: token edit|sign.
    Registry::register::<teapot_api::commands::token_edit::TokenEdit>,
    Registry::register::<teapot_api::commands::token_edit::TokenSign>,
    // bn-1r3d: token crack.
    Registry::register::<teapot_api::commands::token_crack::TokenCrack>,
    // bn-2c0uw: templates list.
    Registry::register::<teapot_api::commands::templates::TemplatesList>,
    // bn-i3c1: baselines save|list|show|export|import.
    Registry::register::<teapot_api::commands::baselines::BaselinesSave>,
    Registry::register::<teapot_api::commands::baselines::BaselinesList>,
    Registry::register::<teapot_api::commands::baselines::BaselinesShow>,
    Registry::register::<teapot_api::commands::baselines::BaselinesExport>,
    Registry::register::<teapot_api::commands::baselines::BaselinesImport>,
    // bn-3rkk: baselines diff.
    Registry::register::<teapot_api::commands::baselines_diff::BaselinesDiff>,
    // bn-2zg9: upstream override list.
    Registry::register::<teapot_api::commands::upstream_override::UpstreamOverrideList>,
    // bn-a4rr: oob status (says it needs an engine: bn-gg3q `needs_engine`), show, export.
    Registry::register_engine_only::<teapot_api::commands::oob::OobStatus>,
    Registry::register::<teapot_api::commands::oob::OobShow>,
    Registry::register::<teapot_api::commands::oob::OobExport>,
    // M6 (notes/m6-layout.md): register each command under its own slot.
    // bn-2m4t: exact-host clearance revocation.
    Registry::register::<teapot_api::commands::clearances::ClearancesDrop>,
    // bn-nfl4: clearance listing with the recorded ALPN offer.
    Registry::register::<teapot_api::commands::clearances::ClearancesList>,
    Registry::register::<teapot_api::commands::clearances::ClearancesShow>,
    // bn-2je8: WebSocket command declarations and handlers.
    Registry::register::<teapot_api::commands::flows_ws::FlowsWsList>,
    Registry::register::<teapot_api::commands::flows_ws::FlowsWsShow>,
    Registry::register_engine_only::<teapot_api::commands::flows_ws::FlowsWsSend>,
    Registry::register::<teapot_api::commands::intercept_ws::WsRulesAdd>,
    Registry::register::<teapot_api::commands::intercept_ws::WsRulesList>,
    Registry::register::<teapot_api::commands::intercept_ws::WsRulesRemove>,
    Registry::register::<teapot_api::commands::intercept_ws::WsQueueList>,
    Registry::register_engine_only::<teapot_api::commands::intercept_ws::WsQueueShow>,
    Registry::register_engine_only::<teapot_api::commands::intercept_ws::WsForward>,
    Registry::register_engine_only::<teapot_api::commands::intercept_ws::WsDrop>,
    Registry::register_engine_only::<teapot_api::commands::intercept_ws::WsEdit>,
    // bn-3pxi: Loopback demo.
    Registry::register::<teapot_api::commands::demo::Demo>,
    // bn-2fg4: per-host upstream backend.
    Registry::register::<teapot_api::commands::upstream::UpstreamBackendList>,
    Registry::register::<teapot_api::commands::upstream::UpstreamBackendSet>,
    Registry::register::<teapot_api::commands::upstream::UpstreamBackendUnset>,
    // bn-18t3t: every other command that needs an engine (`needs_engine` on its
    // spec) is refused here as the CLI refuses it; its handler is in `ENGINE`.
    Registry::register_engine_only::<teapot_api::commands::proxy::ProxyCaptureResume>,
    Registry::register_engine_only::<teapot_api::commands::flows_replay::FlowsReplay>,
    Registry::register_engine_only::<teapot_api::commands::requests::RequestsSend>,
    Registry::register_engine_only::<teapot_api::commands::scripts::ScriptsReload>,
    Registry::register_engine_only::<teapot_api::commands::scripts::ScriptsRun>,
    Registry::register_engine_only::<teapot_api::commands::lua_eval::LuaEval>,
    Registry::register_engine_only::<teapot_api::commands::sessions_check::SessionsCheck>,
    Registry::register_engine_only::<teapot_api::commands::authz_compare::AuthzCompare>,
    Registry::register_engine_only::<teapot_api::commands::macros_record::MacrosRecord>,
    Registry::register_engine_only::<teapot_api::commands::macros_record::MacrosStop>,
    Registry::register_engine_only::<teapot_api::commands::macros_run::MacrosRun>,
    Registry::register_engine_only::<teapot_api::commands::macros_verify::MacrosVerify>,
    Registry::register_engine_only::<teapot_api::commands::crawl::CrawlStart>,
    // bn-32o40: browser visit.
    Registry::register_engine_only::<teapot_api::commands::browser_visit::BrowserVisitCommand>,
    Registry::register_engine_only::<teapot_api::commands::crawl::CrawlStop>,
    Registry::register_engine_only::<teapot_api::commands::leads::LeadsPromote>,
    Registry::register_engine_only::<teapot_api::commands::scan::ScanStart>,
    Registry::register_engine_only::<teapot_api::commands::scan::ScanStop>,
    Registry::register_engine_only::<teapot_api::commands::fuzz::FuzzStart>,
    Registry::register_engine_only::<teapot_api::commands::fuzz::FuzzStop>,
    Registry::register_engine_only::<teapot_api::commands::flows_race::FlowsRace>,
    Registry::register_engine_only::<teapot_api::commands::flows_minimise::FlowsMinimise>,
    Registry::register_engine_only::<teapot_api::commands::params_discover::ParamsDiscover>,
    Registry::register_engine_only::<teapot_api::commands::token_attack::TokenAttack>,
    Registry::register_engine_only::<teapot_api::commands::proxy_setup::ProxySetupCommand>,
    Registry::register_engine_only::<teapot_api::commands::proxy_qr::ProxyQrCommand>,
    Registry::register_engine_only::<teapot_api::commands::upstream_override::UpstreamOverrideClear>,
    Registry::register_engine_only::<teapot_api::commands::oob::OobMint>,
    Registry::register_engine_only::<teapot_api::commands::oob::OobPoll>,
];

/// The handlers of a running engine, with [`EngineCtx`] as context. Add one
/// line per command, in your bone's block. The handler implements
/// `Handler<EngineCtx>`.
pub const ENGINE: &[Register<EngineCtx>] = &[
    // bn-6vy: proxy start (the running instance), stop, status, capture resume, version.
    Registry::register_streaming::<teapot_api::commands::proxy::ProxyStart>,
    Registry::register::<teapot_api::commands::proxy::ProxyStop>,
    Registry::register::<teapot_api::commands::proxy::ProxyStatusCommand>,
    Registry::register::<teapot_api::commands::proxy::ProxyCaptureResume>,
    Registry::register::<teapot_api::commands::version::Version>,
    // bn-2sh: pass attach|show|detach|check, hosts add|remove|list|suggest.
    Registry::register::<teapot_api::commands::pass::PassAttach>,
    Registry::register::<teapot_api::commands::pass::PassShow>,
    Registry::register::<teapot_api::commands::pass::PassDetach>,
    Registry::register::<teapot_api::commands::pass::PassCheck>,
    Registry::register::<teapot_api::commands::hosts::HostsAdd>,
    Registry::register::<teapot_api::commands::hosts::HostsRemove>,
    Registry::register::<teapot_api::commands::hosts::HostsList>,
    Registry::register::<teapot_api::commands::hosts::HostsSuggest>,
    // bn-p77 (wired by bn-1du): ca show|export|install|regenerate.
    Registry::register::<teapot_api::commands::ca::CaShow>,
    Registry::register::<teapot_api::commands::ca::CaExport>,
    Registry::register::<teapot_api::commands::ca::CaInstall>,
    Registry::register::<teapot_api::commands::ca::CaRegenerate>,
    Registry::register::<teapot_api::commands::ca::CaRemoval>, // bn-lxs: config list|get|set|unset|path|reload, projects init|list|show|remove|backup|verify.
    Registry::register::<teapot_api::commands::config::ConfigList>,
    Registry::register::<teapot_api::commands::config::ConfigGet>,
    Registry::register::<teapot_api::commands::config::ConfigSet>,
    Registry::register::<teapot_api::commands::config::ConfigUnset>,
    Registry::register::<teapot_api::commands::config::ConfigPath>,
    Registry::register::<teapot_api::commands::config::ConfigReload>,
    // bn-3pxd: config keys.
    Registry::register::<teapot_api::commands::config::ConfigKeys>,
    Registry::register::<teapot_api::commands::projects::ProjectsInit>,
    Registry::register::<teapot_api::commands::projects::ProjectsList>,
    Registry::register::<teapot_api::commands::projects::ProjectsShow>,
    Registry::register::<teapot_api::commands::projects::ProjectsRemove>,
    Registry::register::<teapot_api::commands::projects::ProjectsBackup>,
    Registry::register::<teapot_api::commands::projects::ProjectsVerify>,
    // bn-2sw: doctor.
    Registry::register::<teapot_api::commands::doctor::Doctor>,
    // bn-30v: flows list|show|tail|export.
    Registry::register::<teapot_api::commands::flows::FlowsList>,
    Registry::register::<teapot_api::commands::flows::FlowsShow>,
    Registry::register_streaming::<teapot_api::commands::flows::FlowsTail>,
    Registry::register::<teapot_api::commands::flows::FlowsExport>,
    // bn-1a5: browser, run.
    Registry::register_streaming::<teapot_api::commands::browser::Browser>,
    // bn-3rgp: browser approve.
    Registry::register::<teapot_api::commands::browser::BrowserApprove>,
    // bn-32o40: browser visit.
    Registry::register::<teapot_api::commands::browser_visit::BrowserVisitCommand>,
    Registry::register::<teapot_api::commands::run::Run>,
    // bn-2nv: guide, schema.
    Registry::register::<teapot_api::commands::guide::Guide>,
    Registry::register::<teapot_api::commands::schema::Schema>,
    // M2 (notes/m2-layout.md): each bone adds its lines directly under its own slot.
    // bn-3hf: scope add|remove|list|clear.
    Registry::register::<teapot_api::commands::scope::ScopeAdd>,
    Registry::register::<teapot_api::commands::scope::ScopeRemove>,
    Registry::register::<teapot_api::commands::scope::ScopeList>,
    Registry::register::<teapot_api::commands::scope::ScopeClear>,
    // bn-1ih: stop, resume.
    Registry::register::<teapot_api::commands::stop::StopCommand>,
    Registry::register::<teapot_api::commands::stop::ResumeCommand>,
    // bn-21q: flows replay.
    Registry::register::<teapot_api::commands::flows_replay::FlowsReplay>,
    // bn-2tc: requests send.
    Registry::register::<teapot_api::commands::requests::RequestsSend>,
    // bn-1gah: requests lookup.
    Registry::register::<teapot_api::commands::requests::RequestsLookup>,
    // bn-u4h5: current accounting snapshot across referenced work.
    Registry::register::<teapot_api::commands::runs::RunsShow>,
    // bn-1w9: flows diff.
    Registry::register::<teapot_api::commands::flows_diff::FlowsDiff>,
    // bn-2bn: intercept rules add|list|remove, intercept on|off, intercept queue list|resume|drop.
    Registry::register::<teapot_api::commands::intercept::InterceptRulesAdd>,
    Registry::register::<teapot_api::commands::intercept::InterceptRulesList>,
    Registry::register::<teapot_api::commands::intercept::InterceptRulesRemove>,
    Registry::register::<teapot_api::commands::intercept::InterceptOn>,
    Registry::register::<teapot_api::commands::intercept::InterceptOff>,
    Registry::register::<teapot_api::commands::intercept::InterceptStatusCommand>,
    Registry::register::<teapot_api::commands::intercept::QueueList>,
    Registry::register::<teapot_api::commands::intercept::QueueShow>,
    Registry::register::<teapot_api::commands::intercept::QueueResume>,
    Registry::register::<teapot_api::commands::intercept::QueueDrop>,
    // bn-2us: rules add|list|remove|toggle|approve|revoke.
    Registry::register::<teapot_api::commands::rules::RulesAdd>,
    Registry::register::<teapot_api::commands::rules::RulesList>,
    Registry::register::<teapot_api::commands::rules::RulesRemove>,
    Registry::register::<teapot_api::commands::rules::RulesToggle>,
    Registry::register::<teapot_api::commands::rules::RulesApprove>,
    Registry::register::<teapot_api::commands::rules::RulesRevoke>,
    // bn-3g0: decode, encode.
    Registry::register::<teapot_api::commands::decode::Decode>,
    Registry::register::<teapot_api::commands::decode::Encode>,
    // bn-2p7: flows import.
    Registry::register::<teapot_api::commands::flows_import::FlowsImport>,
    // bn-pfv: flows tag|note|delete.
    Registry::register::<teapot_api::commands::flows_annotate::FlowsTag>,
    Registry::register::<teapot_api::commands::flows_annotate::FlowsNote>,
    Registry::register::<teapot_api::commands::flows_annotate::FlowsDelete>,
    // bn-24ts: flows values.
    Registry::register::<teapot_api::commands::flows_values::FlowsValues>,
    // bn-1nb: clients (provisional).
    Registry::register_streaming::<teapot_api::commands::clients::ClientsAttach>,
    Registry::register::<teapot_api::commands::clients::ClientsSelect>,
    Registry::register::<teapot_api::commands::clients::ClientsList>,
    // M3 (notes/m3-layout.md): each bone adds its lines directly under its own slot.
    // bn-3j1u: scripts list|reload|run.
    Registry::register::<teapot_api::commands::scripts::ScriptsList>,
    Registry::register::<teapot_api::commands::scripts::ScriptsReload>,
    Registry::register::<teapot_api::commands::scripts::ScriptsRun>,
    // bn-26nu: scripts check.
    Registry::register::<teapot_api::commands::scripts_check::ScriptsCheck>,
    // bn-2wv9: scripts new.
    Registry::register::<teapot_api::commands::scripts_new::ScriptsNew>,
    // bn-1s43: scripts trust|untrust.
    // (bn-2o5i: the first form of scripts trust|untrust|approvals.)
    Registry::register::<teapot_api::commands::scripts_trust::ScriptsTrust>,
    Registry::register::<teapot_api::commands::scripts_trust::ScriptsUntrust>,
    Registry::register::<teapot_api::commands::scripts_trust::ScriptsApprovals>,
    // bn-hnd4: lua eval.
    Registry::register::<teapot_api::commands::lua_eval::LuaEval>,
    // bn-1wd5: scope suggest.
    Registry::register::<teapot_api::commands::scope_suggest::ScopeSuggest>,
    // bn-6keo: script commands.
    Registry::register::<teapot_api::commands::script_commands::CommandsList>,
    // M4 (notes/m4-layout.md): each bone adds its lines directly under its own slot.
    // bn-19mi: jobs list|stop.
    Registry::register::<teapot_api::commands::jobs::JobsList>,
    Registry::register::<teapot_api::commands::jobs::JobsLookup>,
    Registry::register::<teapot_api::commands::jobs::JobsShow>,
    Registry::register::<teapot_api::commands::jobs::JobsStop>,
    // bn-ybs6: sitemap show.
    Registry::register::<teapot_api::commands::sitemap::SitemapShow>,
    // bn-9y70: params list.
    Registry::register::<teapot_api::commands::params::ParamsList>,
    // bn-4rt6: sessions create|list|show|use|remove.
    Registry::register::<teapot_api::commands::sessions::SessionsCreate>,
    Registry::register::<teapot_api::commands::sessions::SessionsList>,
    Registry::register::<teapot_api::commands::sessions::SessionsShow>,
    Registry::register::<teapot_api::commands::sessions::SessionsSet>,
    Registry::register::<teapot_api::commands::sessions::SessionsUse>,
    Registry::register::<teapot_api::commands::sessions::SessionsRemove>,
    // bn-17hn: sessions capture.
    Registry::register::<teapot_api::commands::sessions_capture::SessionsCapture>,
    // bn-2pcb: sessions check.
    Registry::register::<teapot_api::commands::sessions_check::SessionsCheck>,
    // bn-k64x: sessions resume.
    Registry::register::<teapot_api::commands::sessions::SessionsResume>,
    // bn-yur1: authz compare.
    Registry::register::<teapot_api::commands::authz_compare::AuthzCompare>,
    // bn-10kq: authz matrix.
    Registry::register::<teapot_api::commands::authz_matrix::AuthzMatrixCommand>,
    // bn-2mm2: macros list|show|remove.
    Registry::register::<teapot_api::commands::macros::MacrosList>,
    Registry::register::<teapot_api::commands::macros::MacrosShow>,
    Registry::register::<teapot_api::commands::macros::MacrosRemove>,
    // bn-1752: macros record|stop|create.
    Registry::register::<teapot_api::commands::macros_record::MacrosRecord>,
    Registry::register::<teapot_api::commands::macros_record::MacrosStop>,
    Registry::register::<teapot_api::commands::macros_record::MacrosCreate>,
    // bn-211n: macros check.
    Registry::register::<teapot_api::commands::macros_check::MacrosCheck>,
    // bn-3v8u: macros run.
    Registry::register::<teapot_api::commands::macros_run::MacrosRun>,
    // bn-1ocx: macros verify.
    Registry::register::<teapot_api::commands::macros_verify::MacrosVerify>,
    // bn-32p3: crawl start|status|stop.
    Registry::register::<teapot_api::commands::crawl::CrawlStart>,
    Registry::register::<teapot_api::commands::crawl::CrawlStatus>,
    Registry::register::<teapot_api::commands::crawl::CrawlStop>,
    // M5 (notes/m5-layout.md): each bone adds its lines directly under its own slot.
    // bn-2324: checks list|show.
    Registry::register::<teapot_api::commands::checks::ChecksList>,
    Registry::register::<teapot_api::commands::checks::ChecksShow>,
    // bn-2abw: findings list|show|dismiss.
    Registry::register::<teapot_api::commands::findings::FindingsList>,
    Registry::register::<teapot_api::commands::findings::FindingsShow>,
    Registry::register::<teapot_api::commands::findings::FindingsDismiss>,
    // bn-2zjr: findings export.
    Registry::register::<teapot_api::commands::findings_export::FindingsExport>,
    // bn-29js: findings repro.
    Registry::register::<teapot_api::commands::findings_repro::FindingsRepro>,
    // bn-1nu2: findings fix|reopen.
    Registry::register::<teapot_api::commands::findings::FindingsFix>,
    Registry::register::<teapot_api::commands::findings::FindingsReopen>,
    // bn-1ae3: leads list|show|dismiss|promote.
    Registry::register::<teapot_api::commands::leads::LeadsList>,
    Registry::register::<teapot_api::commands::leads::LeadsStatus>,
    Registry::register::<teapot_api::commands::leads::LeadsShow>,
    Registry::register::<teapot_api::commands::leads::LeadsDismiss>,
    Registry::register::<teapot_api::commands::leads::LeadsPromote>,
    // bn-8gw9: scan start|status|stop.
    Registry::register::<teapot_api::commands::scan::ScanStart>,
    Registry::register::<teapot_api::commands::scan::ScanStatus>,
    Registry::register::<teapot_api::commands::scan::ScanStop>,
    // bn-1hcj: fuzz start|status|results|stop.
    Registry::register::<teapot_api::commands::fuzz::FuzzStart>,
    Registry::register::<teapot_api::commands::fuzz::FuzzStatus>,
    Registry::register::<teapot_api::commands::fuzz::FuzzResultsCommand>,
    Registry::register::<teapot_api::commands::fuzz::FuzzStop>,
    // bn-31fz: flows race.
    Registry::register::<teapot_api::commands::flows_race::FlowsRace>,
    // bn-ouj1: flows minimise.
    Registry::register::<teapot_api::commands::flows_minimise::FlowsMinimise>,
    // M6.5 (notes/m6-5-layout.md): register each command under its own slot.
    // bn-3hnr: api import.
    Registry::register::<teapot_api::commands::api_import::ApiImport>,
    // bn-2u1k: api infer.
    Registry::register::<teapot_api::commands::api_infer::ApiInfer>,
    // bn-3907: api diff.
    Registry::register::<teapot_api::commands::api_diff::ApiDiff>,
    // bn-2bvs: params discover.
    Registry::register::<teapot_api::commands::params_discover::ParamsDiscover>,
    // bn-1m2s: discovery results, if a command is needed.
    // bn-1645: token decode.
    Registry::register::<teapot_api::commands::token::TokenDecode>,
    // bn-2znx: token edit|sign.
    Registry::register::<teapot_api::commands::token_edit::TokenEdit>,
    Registry::register::<teapot_api::commands::token_edit::TokenSign>,
    // bn-1r3d: token crack.
    Registry::register::<teapot_api::commands::token_crack::TokenCrack>,
    // bn-2c0uw: templates list.
    Registry::register::<teapot_api::commands::templates::TemplatesList>,
    // bn-1hvi: token attack.
    Registry::register::<teapot_api::commands::token_attack::TokenAttack>,
    // bn-i3c1: baselines save|list|show|export|import.
    Registry::register::<teapot_api::commands::baselines::BaselinesSave>,
    Registry::register::<teapot_api::commands::baselines::BaselinesList>,
    Registry::register::<teapot_api::commands::baselines::BaselinesShow>,
    Registry::register::<teapot_api::commands::baselines::BaselinesExport>,
    Registry::register::<teapot_api::commands::baselines::BaselinesImport>,
    // bn-3rkk: baselines diff.
    Registry::register::<teapot_api::commands::baselines_diff::BaselinesDiff>,
    // bn-1wcr: proxy setup.
    Registry::register::<teapot_api::commands::proxy_setup::ProxySetupCommand>,
    // bn-2id7: proxy qr.
    Registry::register::<teapot_api::commands::proxy_qr::ProxyQrCommand>,
    // bn-2zg9: upstream override list|clear.
    Registry::register::<teapot_api::commands::upstream_override::UpstreamOverrideList>,
    Registry::register::<teapot_api::commands::upstream_override::UpstreamOverrideClear>,
    // bn-a4rr: oob status|mint|poll|show|export.
    Registry::register::<teapot_api::commands::oob::OobStatus>,
    Registry::register::<teapot_api::commands::oob::OobMint>,
    Registry::register::<teapot_api::commands::oob::OobPoll>,
    Registry::register::<teapot_api::commands::oob::OobShow>,
    Registry::register::<teapot_api::commands::oob::OobExport>,
    // M6 (notes/m6-layout.md): register each command under its own slot.
    // bn-2m4t: exact-host clearance revocation.
    Registry::register::<teapot_api::commands::clearances::ClearancesDrop>,
    // bn-nfl4: clearance listing with the recorded ALPN offer.
    Registry::register::<teapot_api::commands::clearances::ClearancesList>,
    Registry::register::<teapot_api::commands::clearances::ClearancesShow>,
    // bn-2je8: WebSocket command declarations and handlers.
    Registry::register::<teapot_api::commands::flows_ws::FlowsWsList>,
    Registry::register::<teapot_api::commands::flows_ws::FlowsWsShow>,
    Registry::register::<teapot_api::commands::flows_ws::FlowsWsSend>,
    Registry::register::<teapot_api::commands::intercept_ws::WsRulesAdd>,
    Registry::register::<teapot_api::commands::intercept_ws::WsRulesList>,
    Registry::register::<teapot_api::commands::intercept_ws::WsRulesRemove>,
    Registry::register::<teapot_api::commands::intercept_ws::WsQueueList>,
    Registry::register::<teapot_api::commands::intercept_ws::WsQueueShow>,
    Registry::register::<teapot_api::commands::intercept_ws::WsForward>,
    Registry::register::<teapot_api::commands::intercept_ws::WsDrop>,
    Registry::register::<teapot_api::commands::intercept_ws::WsEdit>,
    // bn-3pxi: Loopback demo.
    Registry::register::<teapot_api::commands::demo::Demo>,
    // bn-2fg4: per-host upstream backend.
    Registry::register::<teapot_api::commands::upstream::UpstreamBackendList>,
    Registry::register::<teapot_api::commands::upstream::UpstreamBackendSet>,
    Registry::register::<teapot_api::commands::upstream::UpstreamBackendUnset>,
];

/// The registry a running engine serves on its control socket. Its audit rows
/// go through `engine.capture`, carrying the pass in force at `engine.gate`.
///
/// # Errors
///
/// As [`offline_registry`].
pub fn engine_registry(engine: &EngineCtx) -> Result<Registry<EngineCtx>, RegistryError> {
    let mut registry = Registry::new();
    for register in ENGINE {
        register(&mut registry)?;
    }
    registry.set_in_flight(engine.audited.clone());
    // bn-1922t: first, since what follows may read the project by its path.
    registry.add_middleware(moved::MovedProject {
        project: engine.project.clone(),
        store: engine.store.clone(),
    });
    // bn-3p1: while the policy is locked, policy changes are refused (plan 13).
    registry.add_middleware(engine.policy.middleware(engine.project.clone()));
    // Every state-changing command is recorded in the `events` table, through
    // the store writer (plan 13).
    let gate = engine.gate.clone();
    registry.add_middleware(
        AuditLog::new(Arc::new(projects::EngineAudit::new(engine.capture.clone())))
            .with_pass(move || crate::policy_lock::pass_in_force(&gate)),
    );
    // bn-1nb: `@sel` is resolved once, when a command is accepted.
    let project = engine.project.clone();
    let back: clients::BackResolver = Arc::new(move |n| {
        let reader = teapot_store::query::FlowReader::open(&project).ok()?;
        teapot_store::selector::resolve(
            reader.connection(),
            teapot_store::selector::Selector::Back(n),
        )
        .ok()
        .map(|id| id.0)
    });
    registry.set_prepare(clients::SelectionResolver(
        Arc::clone(&engine.clients),
        Some(back),
    ));
    // bn-6keo: the scripts' commands (`t.command`), beside the static ones.
    registry.set_dynamic(crate::lua::commands::Layer);
    // bn-125r: what a script may not call through `t.cmd` (audited refusals).
    registry.add_middleware(crate::lua::ops::cmd::ScriptRules);
    // M4 (notes/m4-layout.md): registry middleware, one slot per bone.
    // bn-2ife: the `[sessions] default` session for sending commands that
    // name none (if it is done as a prepare step rather than in each handler).
    // M5 (notes/m5-layout.md): no M5 bone adds middleware; a bone that finds
    // it needs one says so in its report and takes a line here.
    Ok(registry)
}

/// The registry the CLI runs offline commands in when no engine runs. `project`
/// is the `--project` directory, for the audit sink.
///
/// # Errors
///
/// [`RegistryError`] if a declaration breaks a rule or a name is registered
/// twice (a bug).
pub fn offline_registry(project: Option<PathBuf>) -> Result<Registry<Offline>, RegistryError> {
    let mut registry = Registry::new();
    for register in OFFLINE {
        register(&mut registry)?;
    }
    // bn-gg3q: a command that needs an engine is refused here as the CLI
    // refuses it (`register_engine_only`), never run by a handler.
    if let Some(name) = registry.engine_only_with_handlers().first() {
        return Err(RegistryError::EngineOnlyHandler(name));
    }
    // bn-3p1: while a locked engine runs for the project, the same policy
    // changes are refused here as in the engine (plan 13).
    registry.add_middleware(crate::policy_lock::offline_middleware(project.clone()));
    // Every mutating command that runs offline is audited into the project's
    // `events` table, whichever bone declared it (plan 13).
    let lookup = project.clone();
    registry.add_middleware(
        AuditLog::new(Arc::new(projects::ProjectAudit::new(project)))
            .with_pass(move || crate::policy_lock::offline_pass(lookup.as_deref())),
    );
    Ok(registry)
}

// M6 (notes/m6-layout.md): ownership in each module.
pub mod demo;
pub mod doctor_target;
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
// bn-3ba1: scan start --baseline NAME --fail-on new.
pub mod scan_baseline;
// bn-2bvs: params discover.
pub mod params_discover;
mod params_discover_leads;
// bn-1wcr: proxy setup.
pub mod proxy_setup;
// bn-2id7: proxy qr.
pub mod proxy_qr;
// bn-2zg9: upstream override list|clear.
pub mod upstream_override;
// bn-a4rr: oob status|mint|poll|show|export.
pub mod oob;
