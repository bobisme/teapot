//! Policy lock (plan 13, 7.2): an engine started with a pass or with
//! `--lock-policy` keeps its policy until it stops.
//!
//! Owner: bn-3p1.
//!
//! # When the lock is set
//!
//! At start-up, once, from [`StartPolicy`] and the pass location
//! ([`PolicyLock::at_start`]). The policy is locked when any of these holds:
//!
//! - a pass is named for this run: `--pass FILE`, `TEAPOT_PASS`, or the
//!   attached pass (`[pass] path`). A named pass that cannot be loaded still
//!   locks: it is the approval the engine was started under, and it permits
//!   nothing;
//! - `--enforce` (the engine runs under playpen with the attached pass);
//! - `--lock-policy`.
//!
//! Nothing unlocks a running engine. Changing the policy means stopping the
//! engine and starting it again, which is a person's act at a terminal.
//!
//! # What is refused
//!
//! The declared table [`LOCKED`], applied by one registry middleware
//! ([`PolicyLockMiddleware`]) on both registries, from every client (CLI,
//! socket, TUI, Lua, the engine itself). Refusals are exit 4 with the reason
//! [`REASON`] and the fix [`FIX`]:
//!
//! | Command | Refused while locked |
//! |---|---|
//! | `pass attach`, `pass detach` | always |
//! | `config set`, `config unset` | when the key is in a locked section ([`LOCKED_SECTIONS`]: `pass`): the whole table, or any setting the section has; or a locked setting ([`LOCKED_KEYS`]: `proxy.mode`, bn-24i0) or the whole section that holds it |
//! | `config reload` | when `config.toml` now holds other `pass.*` values than the engine started with |
//! | `scripts trust` | every form but `--dry-run` (which records nothing), so `--follow` too |
//! | `lua eval` | unless the engine was started with `--allow-eval` |
//! | `rules approve`, `browser approve` | always |
//!
//! `teapot resume` is not refused: it widens nothing (plan 9.5). Reads are
//! never refused.
//!
//! bn-1s43: whether locked or not, `scripts trust` in every form (a
//! level-2 re-trust with `--yes`, `--follow`, even `--dry-run`) is refused
//! from a script (a Lua client, `t.cmd`) with exit 4 and the reason
//! [`NOT_FROM_SCRIPT`]: trust is the one thing between a copied project and
//! code running, so only a person or an agent outside the scripts grants
//! it, never a script for itself.
//!
//! A key is matched after it is folded ([`locked_key`]): ASCII case, `_` as
//! `-`, surrounding spaces and quotes and empty parts dropped. So `PASS.Relay`,
//! `"pass"."relay"` and `pass..relay` are refused like `pass.relay`, whatever
//! spellings the `config` handler accepts now or later. A key in the `pass`
//! section that names no setting (`pass.relya`) is not refused here: it goes
//! on to the handler, which answers with the typo error and the nearest key.
//! A typo can change nothing, and the person needs the typo error to see what
//! they meant.
//!
//! # Offline
//!
//! The CLI runs `.offline()` commands such as `config set` in its own process
//! when it does not reach an engine. So that this is no way around the lock, a
//! locked engine writes `.teapot/policy-lock.json` under its engine lock
//! ([`PolicyLock::publish`]), and the offline registry's middleware refuses
//! the same commands while the engine lock is held by the instance that wrote
//! it. A file left by a dead engine, or one copied with a project, is ignored:
//! nobody holds the lock, or the holder is another instance. If the lock or the
//! file cannot be read, a locked command is refused (it fails closed). With no
//! engine running nothing is locked: that is the stop-and-start path.
//!
//! # What the lock is not
//!
//! It stops the policy drifting through teapot's own interface, by accident or
//! by an agent's initiative. It is not containment. A process that shares the
//! user's shell can edit `config.toml`, delete the marker file, restart the
//! engine or run another tool. A hand edit of `config.toml` does not reach a
//! running engine: the engine reads the `pass` section once, at start, and
//! `config reload` of a changed `pass.*` is refused with the reason. The edit
//! takes effect at the next start. Containing an untrusted agent is playpen's
//! job (`--enforce`), or a container's.

use std::fs::{self, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use teapot_api::registry::{
    ClientKind, CommandError, ErrorClass, Failure, Invocation, Middleware, PassInForce,
};
use teapot_store::config::Config;
use teapot_store::config::pass::Pass as PassConfig;
use teapot_store::lock::EngineLock;
use teapot_store::project::ProjectDir;

use crate::commands::Offline;
use crate::commands::projects::located;
use crate::gate::Gate;
use crate::gate::load::{PassLocation, PassSource};

/// The stable reason of every policy-lock refusal.
pub const REASON: &str = "policy-locked";

/// The fix every refusal names: stop the engine, then start it again with the
/// policy wanted.
pub const FIX: &str = "teapot proxy stop";

/// The reason `scripts trust` from a script is refused with (bn-1s43).
pub const NOT_FROM_SCRIPT: &str = teapot_lua::api::cmd::REFUSED_REASON;

/// The file a locked engine writes in `.teapot/` for other teapot processes.
pub const MARKER_FILE: &str = "policy-lock.json";

/// Largest marker file read; it is a few hundred bytes.
const MARKER_MAX: u64 = 64 * 1024;

/// Sections of `config.toml` whose every setting is locked.
pub const LOCKED_SECTIONS: &[&str] = &["pass"];

/// Single settings of other sections that are locked, `section.setting`.
///
/// bn-24i0: `proxy.mode` decides where all traffic goes (upstream mode
/// makes the proxy a destination the pass must permit), so changing it is a
/// policy change. `config set|unset` of the whole section that holds one is
/// refused too.
pub const LOCKED_KEYS: &[&str] = &["proxy.mode"];

/// What the lock is not, for `pass show` and `proxy status`.
pub const NOT_CONTAINMENT: &str = "the lock stops the policy changing through teapot's own \
     commands; it is not containment: a process sharing your shell can edit files, restart \
     the engine or run other tools (use --enforce for containment)";

/// When a locked command is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// Always.
    Always,
    /// Unless the engine was started with `--allow-eval`.
    UnlessAllowEval,
    /// When the `key` argument is in a locked section ([`locked_key`]).
    PolicyKey,
    /// When `config.toml` holds other locked values than at start.
    PolicyKeysChanged,
    /// The command's handler decides: the middleware does not know what the
    /// command's argument means for the engine (`scripts run`: a file
    /// outside the engine's script directories, bn-3j1u).
    InHandler,
    /// Unless its `dry_run` argument is true: a dry run records nothing
    /// (`scripts trust --dry-run`, bn-1s43).
    UnlessDryRun,
}

/// One entry of [`LOCKED`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Locked {
    /// The dotted command name.
    pub command: &'static str,
    /// When it is refused.
    pub rule: Rule,
    /// How `pass show` and `proxy status` list it.
    pub shown: &'static str,
}

impl Locked {
    const fn new(command: &'static str, rule: Rule, shown: &'static str) -> Self {
        Self {
            command,
            rule,
            shown,
        }
    }
}

/// Every command the lock refuses (plan 13).
///
/// Commands not built yet (`pass attach|detach`: bn-2sh; `scripts trust`, `lua eval`: M3) are
/// refused by name as soon as they are registered. The test
/// `every_policy_command_is_classified` fails when a mutating `pass`,
/// `scripts`, `lua` or `config` command is registered without a line here or
/// in [`NOT_LOCKED`].
pub const LOCKED: &[Locked] = &[
    Locked::new("pass.attach", Rule::Always, "pass attach"),
    Locked::new("pass.detach", Rule::Always, "pass detach"),
    Locked::new(
        "config.set",
        Rule::PolicyKey,
        "config set pass.* or proxy.mode",
    ),
    Locked::new(
        "config.unset",
        Rule::PolicyKey,
        "config unset pass.* or proxy.mode",
    ),
    Locked::new(
        "config.reload",
        Rule::PolicyKeysChanged,
        "config reload of changed pass.*",
    ),
    Locked::new(
        "scripts.trust",
        Rule::UnlessDryRun,
        "scripts trust (and --follow; --dry-run is allowed)",
    ),
    Locked::new("lua.eval", Rule::UnlessAllowEval, "lua eval"),
    // M2 (notes/m2-layout.md): each bone adds its lines directly under its own slot.
    // bn-2us: rules approve (bn-1f9: refused while locked).
    Locked::new("rules.approve", Rule::Always, "rules approve"),
    // M3 (notes/m3-layout.md): each bone adds its lines directly under its own slot.
    // (`scripts.trust` and `lua.eval` are above since M1.)
    // bn-1s43: scripts trust --follow (refused while locked; a flag of scripts.trust).
    // (`scripts.trust` above is `Rule::UnlessDryRun` since bn-1s43: every form
    // but `--dry-run`, so `--follow` too.)
    // bn-3j1u: scripts run of a file outside the script directories (refused while locked).
    Locked::new(
        "scripts.run",
        Rule::InHandler,
        "scripts run of a file outside the script directories",
    ),
    // M4 (notes/m4-layout.md): each bone adds its lines directly under its own slot.
    // bn-ouw4: `config set proxy.mode` and `proxy start --mode`, if the bone
    // decides a mode change widens what the proxy reaches (upstream mode
    // still needs the proxy's address on the pass; say which in the report).
    // bn-24i0 (lead default, decided): `config set|unset proxy.mode` is
    // locked through `LOCKED_KEYS` (the `config.set`/`config.unset` lines
    // above, `Rule::PolicyKey`). `proxy start --mode` needs no line: while a
    // locked engine runs, a start with another mode is refused already, and
    // a new start is the stop-and-start path.
    // bn-3rgp: browser approve, the approval with no terminal (refused while
    // locked, like rules approve; `browser --approve-config` at a terminal is
    // the person's form).
    Locked::new("browser.approve", Rule::Always, "browser approve"),
    // M5 (notes/m5-layout.md): each bone adds its lines directly under its own
    // slot. No M5 command is expected to be locked: none widens the pass,
    // scope or policy. A bone that decides otherwise adds its line here and
    // says why in its report.
    // M6.5 (notes/m6-5-layout.md): the same rule.
    // bn-1wcr: proxy setup is not locked (decided: owner question 9); see
    // its line in NOT_LOCKED.
];

/// Mutating commands in the policy nouns that the lock deliberately lets
/// through, with the reason.
pub const NOT_LOCKED: &[(&str, &str)] = &[
    (
        "resume",
        "lifts a pass stop only once the pass is valid again; widens nothing (plan 9.5)",
    ),
    // bn-6vy.
    (
        "proxy.start",
        "returns the running engine, or refuses other settings; changes no policy",
    ),
    (
        "proxy.stop",
        "stopping is the documented way out of a locked policy (FIX); widens nothing",
    ),
    (
        "proxy.capture.resume",
        "restarts capture to the store after a disk or writer failure; widens nothing",
    ),
    (
        "clearances.drop",
        "deletes stored credentials for one exact host; it only narrows what may be sent and changes no pass or scope",
    ),
    // bn-2nv: classified so that every mutating command is (see the test
    // `every_mutating_command_is_classified`).
    (
        "hosts.add",
        "a pin chooses which address an allowed name resolves to; the gate still checks the resolved address against the pass, and under --enforce playpen does",
    ),
    (
        "hosts.remove",
        "an unpinned name resolves as before or not at all under --enforce; the pass is unchanged",
    ),
    (
        "upstream.backend.set",
        "chooses the transport (native or impersonate) that reaches an allowed host; the gate still checks scope and the pass first, and the impersonate backend is no wider than native",
    ),
    (
        "upstream.backend.unset",
        "returns a host to the native transport; the pass and scope are unchanged",
    ),
    (
        "ca.regenerate",
        "replaces the CA that signs intercepted certificates; it changes what clients trust, not what the pass permits",
    ),
    (
        "projects.init",
        "creates a project directory; changes no existing pass, and refuses a project an engine holds",
    ),
    (
        "projects.remove",
        "deletes a project's store; refuses a project an engine holds, so it cannot unlock a running policy",
    ),
    ("projects.backup", "copies a project; changes nothing in it"),
    // bn-1a5.
    (
        "browser",
        "starts a browser through the proxy, sandbox on; its traffic meets the same gate; --approve-config is kept outside the project and changes no pass",
    ),
    (
        "run",
        "runs a command through the proxy; its traffic meets the same gate; widens nothing",
    ),
    // M2 (notes/m2-layout.md): each bone adds its lines directly under its own slot.
    // (`resume` above is bn-1ih's.)
    // bn-3hf: scope add|remove|list|clear.
    (
        "scope.add",
        "scope is not policy (plan 13): it lists what is interesting and what originated traffic may aim at, and the pass still decides what may be sent",
    ),
    (
        "scope.remove",
        "narrows what originated traffic may touch; changes no pass or policy",
    ),
    (
        "scope.clear",
        "narrows what originated traffic may touch to nothing; changes no pass or policy",
    ),
    // bn-1ih: stop, resume.
    (
        "stop",
        "halts originated traffic and jobs; it only narrows and changes no policy",
    ),
    // bn-21q: flows replay.
    (
        "flows.replay",
        "sends originated traffic through the same stop, window, scope, pass and ceiling checks; changes no pass, scope or policy",
    ),
    // bn-2tc: requests send.
    (
        "requests.send",
        "originated traffic: scope and the pass decide, a unit is spent; it changes no pass, scope or policy",
    ),
    // bn-2bn: intercept rules add|list|remove, intercept on|off, intercept queue list|resume|drop.
    (
        "intercept.rules.add",
        "pauses matching flows for a person or agent to decide; changes no pass, scope or what the proxy may reach",
    ),
    (
        "intercept.rules.remove",
        "stops pausing matching flows; changes no pass, scope or what the proxy may reach",
    ),
    (
        "intercept.on",
        "lets the intercept rules pause flows again; changes no pass, scope or what the proxy may reach",
    ),
    (
        "intercept.off",
        "stops all pausing; changes no pass, scope or what the proxy may reach",
    ),
    (
        "intercept.queue.resume",
        "lets a paused flow go on; an edited request is judged by the scope and the pass like any originated request",
    ),
    (
        "intercept.queue.drop",
        "drops a paused flow; it only narrows what is sent",
    ),
    // bn-2je8: WebSocket rules, decisions and injection.
    (
        "intercept.ws.rules.add",
        "pauses matching WebSocket messages; changes no pass, scope or reachable destination",
    ),
    (
        "intercept.ws.rules.remove",
        "stops pausing matching WebSocket messages; changes no pass, scope or reachable destination",
    ),
    (
        "intercept.ws.forward",
        "releases an already admitted paused message unchanged; changes no policy",
    ),
    (
        "intercept.ws.drop",
        "drops a paused WebSocket message; it only narrows what is sent",
    ),
    (
        "intercept.ws.edit",
        "a client-to-server content edit rechecks current scope and spends no request unit; a client-bound edit widens nothing",
    ),
    (
        "flows.ws.send",
        "server-bound injection is originated and rechecks scope, pass, exact address, stop and request units; client-bound injection widens no destination",
    ),
    // bn-2us: rules add|list|remove|toggle|revoke (approve is in LOCKED).
    (
        "rules.add",
        "a rule edits traffic that already passes the gate; an edited request is originated and meets scope and the pass at write time; a map-local file is read only once approved, and approving is locked",
    ),
    (
        "rules.remove",
        "stops a rule from running; changes no pass, scope or policy",
    ),
    (
        "rules.toggle",
        "switches a rule off or on; an unapproved map-local rule stays unread; changes no pass, scope or policy",
    ),
    (
        "rules.revoke",
        "withdraws a map-local approval, so the rule reads nothing; it only narrows what runs",
    ),
    // bn-2p7: flows import.
    (
        "flows.import",
        "stores flows read from a file as records of origin import; sends nothing and changes no pass, scope or policy",
    ),
    // bn-pfv: flows tag|note|delete.
    (
        "flows.tag",
        "annotates flows; changes no pass, scope or what the proxy may reach",
    ),
    (
        "flows.note",
        "annotates a flow; changes no pass, scope or what the proxy may reach",
    ),
    (
        "flows.delete",
        "removes captured flows; changes no pass or scope, and the audit log keeps the record",
    ),
    // bn-1nb: clients (provisional).
    // M3 (notes/m3-layout.md): each bone adds its lines directly under its own slot.
    // bn-3j1u: scripts reload (`scripts run` is in LOCKED).
    (
        "scripts.reload",
        "loads the scripts the user and the project keep in their script directories; a project script runs only at an approved digest, and approving is locked",
    ),
    // bn-2wv9: scripts new.
    (
        "scripts.new",
        "writes a template file into a script directory and runs nothing; a project script still needs an approved digest, and approving is locked",
    ),
    // bn-1s43: scripts untrust (it only narrows).
    // (bn-2o5i: the first form of scripts untrust.)
    (
        "scripts.untrust",
        "withdraws the trust of project scripts; it only narrows what runs (plan 13)",
    ),
    // bn-6keo: script commands (how a dynamic command is classified).
    // M4 (notes/m4-layout.md): each bone adds its lines directly under its own slot.
    // bn-19mi: jobs stop ("halts originated traffic").
    (
        "jobs.stop",
        "halts originated traffic and only narrows what teapot sends; it changes no pass, scope or what the proxy may reach",
    ),
    // bn-4rt6: sessions create|use|remove.
    (
        "sessions.create",
        "stores an identity's values and the origins they may go to; changes no pass, scope or what may be sent anywhere",
    ),
    (
        "sessions.set",
        "changes a session's origins, login macro and logged-out rule; the pass and scope still decide what may be sent",
    ),
    (
        "sessions.use",
        "chooses which session originated traffic is sent as; the pass and scope still decide what may be sent",
    ),
    (
        "sessions.remove",
        "deletes a session and its values; changes no pass or scope, and the audit log keeps the record",
    ),
    // bn-17hn: sessions capture.
    (
        "sessions.capture",
        "reads captured flows and stores a session and its login macro; it sends nothing, changes no pass or scope, and never widens an existing session's origins",
    ),
    // bn-2pcb: sessions check.
    (
        "sessions.check",
        "originated traffic: two GETs, each judged by scope and the pass and spending a unit; with --save it writes a session's logged-out rule; changes no pass, scope or policy",
    ),
    // bn-k64x: sessions resume.
    (
        "sessions.resume",
        "makes a paused session active again; it sends nothing itself, and the pass and scope still decide what may be sent as it",
    ),
    // bn-yur1: authz compare.
    (
        "authz.compare",
        "originated traffic: replays captured requests as listed sessions, each judged by scope and the pass and spending a unit, in a job with its own budget; writes comparison rows; changes no pass, scope or policy",
    ),
    // bn-1752: macros record|stop|create.
    (
        "macros.record",
        "marks the engine as recording a macro; sends nothing and changes no pass, scope or what the proxy may reach",
    ),
    (
        "macros.stop",
        "writes a macro file and session secrets from captured flows; sends nothing and changes no pass, scope or what the proxy may reach",
    ),
    (
        "macros.create",
        "writes a macro file and session secrets from captured flows; sends nothing and changes no pass, scope or what the proxy may reach",
    ),
    // bn-2mm2: macros remove.
    (
        "macros.remove",
        "deletes a macro file in the project; changes no pass, scope or what the proxy may reach, and the audit log keeps the record",
    ),
    // bn-3v8u: macros run.
    (
        "macros.run",
        "originated traffic: each step goes through the session sender, scope and the pass decide and a unit is spent per step; it changes no pass, scope or policy",
    ),
    // bn-1ocx: macros verify.
    (
        "macros.verify",
        "originated traffic: the macro runs twice through the session sender, scope and the pass decide and a unit is spent per step in each run; it writes the macro's own verified marker, and changes no pass, scope or policy",
    ),
    // bn-32p3: crawl start|stop. bn-11yf: --mode browser sends through the
    // job's own proxy listener, so the same gate holds.
    (
        "crawl.start",
        "originated traffic in a job: every request goes through the session sender, scope and the pass decide and a unit is spent per request; in browser mode every browser request goes through the job's proxy listener, under the same scope, pass and budget; it changes no pass, scope or policy",
    ),
    (
        "crawl.stop",
        "only narrows: it stops one crawl job and sends nothing; it changes no pass, scope or policy",
    ),
    // bn-32o40: browser visit, a job like a browser crawl.
    (
        "browser.visit",
        "originated traffic in a job: every browser request goes through the job's proxy listener, scope and the pass decide, a unit is spent per request and anything off the visit's origin is refused; it changes no pass, scope or policy",
    ),
    // M5 (notes/m5-layout.md): each bone adds its lines directly under its own
    // slot, one entry per mutating command, with the reason it is not locked.
    // bn-8gw9: scan start|stop (originated traffic in a job, like crawl.start).
    (
        "scan.start",
        "originated traffic in a job: every probe and payload is admitted in the scan job and goes through the session sender, scope and the pass decide and a unit is spent per request; it changes no pass, scope or policy",
    ),
    (
        "scan.stop",
        "only narrows: it stops one scan job and sends nothing; it changes no pass, scope or policy",
    ),
    // bn-1hcj: fuzz start|stop.
    (
        "fuzz.start",
        "originated traffic in a job: sends variations of one captured request through the session sender, scope and the pass decide and a unit is spent per request, under the job's budget; stores the flows and result rows it makes; changes no pass, scope or policy",
    ),
    (
        "fuzz.stop",
        "only narrows: it stops one fuzz job and sends nothing; it changes no pass, scope or policy",
    ),
    // bn-31fz: flows race.
    (
        "flows.race",
        "originated traffic in a job: sends copies of one captured request (or a macro step) at once through the session sender, scope and the pass decide, all units are reserved before a connection opens, under the job's budget; stores the flows it sends and may record a finding; changes no pass, scope or policy",
    ),
    // bn-ouj1: flows minimise.
    (
        "flows.minimise",
        "originated traffic in a job: replays one captured request with parts removed through the session sender, scope and the pass decide and a unit is spent per request, under the job's budget; stores the flows it sends; changes no pass, scope or policy",
    ),
    // bn-2abw: findings dismiss.
    (
        "findings.dismiss",
        "marks a finding dismissed with a reason, reversibly; it sends nothing and changes no pass, scope or what the proxy may reach, and the audit log keeps the record",
    ),
    // bn-29js: findings repro (with --verify it sends once).
    (
        "findings.repro",
        "prints a finding's stored request as commands; with --verify it sends that one request once through the session sender, so scope and the pass decide and a unit is spent, and records the verdict; changes no pass, scope or policy",
    ),
    // bn-1nu2: findings fix|reopen.
    (
        "findings.fix",
        "marks a finding fixed with a reason and keeps the reason in its note; it sends nothing and changes no pass, scope or what the proxy may reach, and the audit log keeps the record",
    ),
    (
        "findings.reopen",
        "opens a fixed or dismissed finding again with a reason and keeps the reason in its note; it sends nothing and changes no pass, scope or what the proxy may reach, and the audit log keeps the record",
    ),
    // bn-1ae3: leads dismiss|promote.
    (
        "leads.dismiss",
        "hides a lead (or a rule's leads) from the list, reversibly; it sends nothing and changes no pass, scope or what the proxy may reach, and the audit log keeps the record",
    ),
    (
        "leads.promote",
        "records one finding from a lead with a note; it sends nothing and changes no pass, scope or what the proxy may reach, and the audit log keeps the record",
    ),
    // bn-2zjr: findings export file. bn-1mdq: these reads are marked
    // mutating so a successful action leaves the redacted, project-local
    // witness used by the demo tour.
    (
        "findings.show",
        "reads a stored finding and appends only a redacted action-audit row; changes no pass, scope or policy",
    ),
    (
        "findings.export",
        "reads stored findings, appends only a redacted action-audit row and may write an operator-chosen report file; changes no pass, scope or policy",
    ),
    // M6.5 (notes/m6-5-layout.md): a line under your slot for each mutating
    // command the lock lets through.
    // bn-3hnr: api import (file, and the URL form of bn-1r35).
    (
        "api.import",
        "stores the operations an API description names; a file is read and nothing is sent; a URL is fetched with one bounded GET (or, with --graphql, one introspection POST), the request and each redirect hop judged by scope and the pass and spending a unit; no reference to another file or URL is followed, and it changes no pass, scope or what the proxy may reach, and the audit log keeps the record",
    ),
    // bn-2u1k: api infer --output.
    (
        "api.infer",
        "reads captured flows and may write an operator-chosen description file; it sends nothing and changes no pass, scope or what the proxy may reach, and the audit log keeps the record",
    ),
    // bn-3907: api diff (raises leads).
    (
        "api.diff",
        "compares imported API descriptions with captured flows and raises leads for what is undocumented; it sends nothing and changes no pass, scope or what the proxy may reach, and the audit log keeps the record",
    ),
    // bn-2bvs: params discover.
    (
        "params.discover",
        "originated traffic in a job: sends copies of one captured request with candidate names added, to that request's own destination, through the session sender, scope and the pass decide and a unit is spent per request, under the job's budget; stores the flows it sends; changes no pass, scope or policy",
    ),
    // bn-2znx: token edit|sign --output (and --apply of bn-2r2w).
    (
        "token.edit",
        "mutating only with --apply: sends one captured request once with its token edited, to that request's own destination, as recorded, in a job of one request: scope and the pass decide and a unit is spent; stores the flow it sends; changes no pass, scope or policy",
    ),
    (
        "token.sign",
        "mutating only with --apply: sends one captured request once with its token signed with the operator's key, to that request's own destination, as recorded, in a job of one request: scope and the pass decide and a unit is spent; stores the flow it sends; changes no pass, scope or policy",
    ),
    // bn-1hvi: token attack.
    (
        "token.attack",
        "originated traffic in a job: sends copies of one captured request with its token replaced by known forgeries, to that request's own destination, as recorded, scope and the pass decide and a unit is spent per request, under the job's budget; stores the flows it sends and records findings; changes no pass, scope or policy",
    ),
    // bn-i3c1: baselines save|import|export.
    (
        "baselines.save",
        "stores a copy of one finished scan's results under a name; it sends nothing and changes no pass, scope or what the proxy may reach, and the audit log keeps the record",
    ),
    (
        "baselines.import",
        "stores a baseline read from one local file; it sends nothing and changes no pass, scope or what the proxy may reach, and the audit log keeps the record",
    ),
    (
        "baselines.export",
        "reads a stored baseline, appends only a redacted action-audit row and writes an operator-chosen file; changes no pass, scope or policy",
    ),
    // bn-1wcr: proxy setup. Owner question 9 (notes/m6-5-layout.md),
    // decided yes: allowed while locked, always refused under enforcement.
    (
        "proxy.setup",
        "opens a listener on one operator-chosen address that serves only the setup page and the public CA certificate, after the operator confirms it; it relays nothing and changes no pass, scope or what the proxy may reach, and it is refused under enforcement",
    ),
    // bn-2id7: proxy qr. Mutating only so that every showing of the secret
    // URL is audited; allowed while locked, refused under enforcement.
    (
        "proxy.qr",
        "shows the URL of the setup listener the operator already opened and confirmed; it opens, changes and sends nothing, and it is refused under enforcement",
    ),
    // bn-2zg9: upstream override clear.
    (
        "upstream.override.clear",
        "returns one exact host from a runtime impersonate override to native transport in the running engine and keeps automatic switching off for it; scope, the pass and the allocator still decide every request, and it changes no pass, scope or config",
    ),
    // M6 (notes/m6-layout.md): register each command under its own slot.
    // bn-yzb1: doctor --target.
    (
        "doctor",
        "ordinary doctor and --dry-run lower to read-only; live --target sends only bounded audited diagnostic GETs, each judged by scope and the pass and spending a unit; it changes no pass, scope or policy",
    ),
    // bn-2je8: WebSocket command declarations and handlers.
    // bn-3pxi: Loopback demo.
    (
        "demo",
        "the command channel handler launches nothing; the CLI creates a separate throwaway project and starts an immutable loopback-contained engine",
    ),
    // bn-a4rr: the oob binding.
    (
        "oob.mint",
        "asks the configured oob server for a label and records it in the project store; the gate checks the server's address against the pass first, and it changes no pass, scope or config",
    ),
    (
        "oob.poll",
        "copies this project's interactions from the configured oob server into the project store; the gate checks the server's address against the pass first, and it changes no pass, scope or config",
    ),
    (
        "oob.export",
        "writes one stored interaction's bytes to a private file; it sends nothing and changes no pass, scope or config",
    ),
];

/// The [`LOCKED`] entry for `command`.
#[must_use]
pub fn rule_for(command: &str) -> Option<&'static Locked> {
    LOCKED.iter().find(|l| l.command == command)
}

/// The start-up facts the lock is set from. `proxy start` (bn-6vy) fills it
/// from the global flags; the playpen launcher (bn-wzw) sets `enforce` for the
/// engine it starts inside the sandbox.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StartPolicy {
    /// `--pass FILE`, already absolute.
    pub pass: Option<PathBuf>,
    /// `--enforce`.
    pub enforce: bool,
    /// `--lock-policy`.
    pub lock_policy: bool,
    /// `--allow-eval`: keep `lua eval` while locked. The chunk then runs in
    /// a Lua state of its own, without `os`, `io`, `debug`, `package` and
    /// file loading, with only the reading part of `t` (bn-2mrh).
    pub allow_eval: bool,
}

/// Why the policy is locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LockReason {
    /// A pass named by `--pass`.
    PassFlag,
    /// A pass named by `TEAPOT_PASS`.
    PassEnv,
    /// The attached pass (`[pass] path`).
    AttachedPass,
    /// `--enforce`.
    Enforce,
    /// `--lock-policy`.
    LockPolicyFlag,
}

impl LockReason {
    /// One phrase for messages.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::PassFlag => "started with --pass",
            Self::PassEnv => "started with TEAPOT_PASS",
            Self::AttachedPass => "started with the attached pass",
            Self::Enforce => "started with --enforce",
            Self::LockPolicyFlag => "started with --lock-policy",
        }
    }
}

fn describe(reasons: &[LockReason]) -> String {
    reasons
        .iter()
        .map(|r| r.describe())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The lock state, for `pass show` and `proxy status` (bn-2sh, bn-6vy) and
/// the marker file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockStatus {
    /// Whether the policy is locked.
    pub locked: bool,
    /// Why; empty when not locked.
    pub reasons: Vec<LockReason>,
    /// What is refused while locked; empty when not locked.
    pub refused: Vec<String>,
    /// The locked settings (`pass.*`); empty when not locked.
    pub locked_keys: Vec<String>,
    /// `--allow-eval` was given.
    pub allow_eval: bool,
    /// The pass in force, when one was loaded.
    pub pass: Option<PassInForce>,
    /// The pass file named at start, loaded or not.
    pub pass_path: Option<String>,
    /// What the lock is not ([`NOT_CONTAINMENT`]).
    pub note: String,
}

#[derive(Debug)]
struct Inner {
    reasons: Vec<LockReason>,
    allow_eval: bool,
    pass_path: Option<PathBuf>,
    /// `[pass]` as `config.toml` had it at start.
    start: PassConfig,
}

/// The lock of one engine, fixed at start. Clones share it.
#[derive(Debug, Clone)]
pub struct PolicyLock {
    inner: Arc<Inner>,
}

impl PolicyLock {
    /// The lock for an engine started with `policy`, the pass `pass` names
    /// (from `gate::load::locate`) and `[pass]` as read at start.
    #[must_use]
    pub fn at_start(
        policy: &StartPolicy,
        pass: Option<&PassLocation>,
        config: &PassConfig,
    ) -> Self {
        let mut reasons = Vec::new();
        if let Some(location) = pass {
            reasons.push(match location.source {
                PassSource::Flag => LockReason::PassFlag,
                PassSource::Env => LockReason::PassEnv,
                PassSource::Config => LockReason::AttachedPass,
            });
        }
        if policy.enforce {
            reasons.push(LockReason::Enforce);
        }
        if policy.lock_policy {
            reasons.push(LockReason::LockPolicyFlag);
        }
        Self {
            inner: Arc::new(Inner {
                reasons,
                allow_eval: policy.allow_eval,
                pass_path: pass.map(|p| p.path.clone()),
                start: config.clone(),
            }),
        }
    }

    /// An engine with no pass and no `--lock-policy`.
    #[must_use]
    pub fn unlocked() -> Self {
        Self::at_start(&StartPolicy::default(), None, &PassConfig::default())
    }

    /// Whether the policy is locked.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        !self.inner.reasons.is_empty()
    }

    /// `scripts run` of a file outside the script directories (bn-3j1u): the
    /// file would run unreviewed, so it is refused while the policy is
    /// locked. The handler calls it; it knows which files are outside.
    ///
    /// # Errors
    ///
    /// [`PolicyLockError::OutsideScripts`] when the policy is locked.
    pub fn refuse_outside_script(&self) -> Result<(), PolicyLockError> {
        if self.is_locked() {
            Err(PolicyLockError::OutsideScripts {
                why: describe(&self.inner.reasons),
            })
        } else {
            Ok(())
        }
    }

    /// Why it is locked.
    #[must_use]
    pub fn reasons(&self) -> &[LockReason] {
        &self.inner.reasons
    }

    /// The report, with the pass in force (see [`pass_in_force`]).
    #[must_use]
    pub fn status(&self, pass: Option<PassInForce>) -> LockStatus {
        let locked = self.is_locked();
        let allow_eval = self.inner.allow_eval;
        LockStatus {
            locked,
            reasons: self.inner.reasons.clone(),
            refused: if locked {
                LOCKED
                    .iter()
                    .filter(|l| !(allow_eval && l.rule == Rule::UnlessAllowEval))
                    .map(|l| l.shown.to_owned())
                    .collect()
            } else {
                Vec::new()
            },
            locked_keys: if locked {
                LOCKED_SECTIONS
                    .iter()
                    .map(|s| format!("{s}.*"))
                    .chain(LOCKED_KEYS.iter().map(|k| (*k).to_owned()))
                    .collect()
            } else {
                Vec::new()
            },
            allow_eval,
            pass,
            pass_path: self
                .inner
                .pass_path
                .as_ref()
                .map(|p| p.display().to_string()),
            note: NOT_CONTAINMENT.to_owned(),
        }
    }

    /// The middleware for this engine's registry; `project` is the project it
    /// runs, whose `config.toml` `config reload` reads.
    #[must_use]
    pub fn middleware(&self, project: ProjectDir) -> PolicyLockMiddleware {
        PolicyLockMiddleware {
            source: Source::Engine {
                lock: self.clone(),
                project,
            },
        }
    }

    /// Writes the marker file for other teapot processes when locked, or
    /// removes a stale one when not. Call it under the engine lock; keep the
    /// returned guard until just before the lock is released: dropping it
    /// removes the file.
    ///
    /// # Errors
    ///
    /// The I/O error. A locked engine that cannot tell the CLI it is locked
    /// should not start.
    pub fn publish(
        &self,
        project: &ProjectDir,
        instance: &str,
        pass: Option<PassInForce>,
    ) -> io::Result<Published> {
        let path = marker_path(project);
        if !self.is_locked() {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            return Ok(Published {
                path: None,
                instance: instance.to_owned(),
            });
        }
        let marker = Marker {
            instance: instance.to_owned(),
            status: self.status(pass),
            start: self.inner.start.clone(),
        };
        let text = serde_json::to_vec(&marker).map_err(io::Error::other)?;
        let tmp = project.store().join(format!("{MARKER_FILE}.tmp"));
        match fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        // `create_new` does not follow a link planted at `tmp`; the rename
        // replaces whatever entry is at `path`, a link included.
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(&text)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &path)?;
        Ok(Published {
            path: Some(path),
            instance: instance.to_owned(),
        })
    }
}

/// The published marker; dropping it removes the file if it is still this
/// instance's.
#[derive(Debug)]
pub struct Published {
    path: Option<PathBuf>,
    instance: String,
}

impl Drop for Published {
    fn drop(&mut self) {
        if let Some(path) = &self.path
            && read_marker(path).is_ok_and(|m| m.instance == self.instance)
        {
            let _ = fs::remove_file(path);
        }
    }
}

/// What the marker file holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Marker {
    instance: String,
    status: LockStatus,
    start: PassConfig,
}

fn marker_path(project: &ProjectDir) -> PathBuf {
    project.store().join(MARKER_FILE)
}

fn read_marker(path: &Path) -> io::Result<Marker> {
    let meta = path.symlink_metadata()?;
    if !meta.file_type().is_file() || meta.len() > MARKER_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a policy-lock file", path.display()),
        ));
    }
    let mut text = String::new();
    fs::File::open(path)?
        .take(MARKER_MAX)
        .read_to_string(&mut text)?;
    serde_json::from_str(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// The lock of the engine running for `project`, as another process sees it:
/// `None` when no engine runs or the running one is not locked.
///
/// # Errors
///
/// [`PolicyLockError::Unknown`] when the engine lock or the marker cannot be
/// read (a locked command is then refused).
fn live_marker(project: &ProjectDir) -> Result<Option<Marker>, PolicyLockError> {
    let unknown = |e: &dyn std::fmt::Display| PolicyLockError::Unknown(e.to_string());
    let Some(holder) = EngineLock::holder(&project.lock_path()).map_err(|e| unknown(&e))? else {
        return Ok(None);
    };
    match read_marker(&marker_path(project)) {
        Ok(marker) if marker.instance == holder.instance && marker.status.locked => {
            Ok(Some(marker))
        }
        Ok(_) => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(unknown(&e)),
    }
}

/// The lock of the engine running for `project`, for `pass show` and `proxy
/// status` when they run offline (bn-2sh, bn-6vy). `None` when no locked
/// engine runs, or when that cannot be read.
#[must_use]
pub fn live_status(project: &ProjectDir) -> Option<LockStatus> {
    live_marker(project).ok().flatten().map(|m| m.status)
}

/// The pass in force for an offline audit row: the pass of the locked engine
/// running for the project, if one runs.
#[must_use]
pub fn offline_pass(project: Option<&Path>) -> Option<PassInForce> {
    offline_dir(project)
        .and_then(|dir| live_status(&dir))
        .and_then(|s| s.pass)
}

/// The pass in force at the gate, for audit rows and the lock report: the
/// pass `id` and the digest of the pass being applied.
#[must_use]
pub fn pass_in_force(gate: &Gate) -> Option<PassInForce> {
    gate.status().pass.map(|p| PassInForce {
        id: p.id,
        digest: p.current_digest,
    })
}

fn offline_dir(project: Option<&Path>) -> Option<ProjectDir> {
    located(&Offline::new(project.map(Path::to_owned)))
        .ok()
        .map(|l| l.dir)
}

/// The middleware for the offline registry: it refuses locked commands while
/// a locked engine runs for the project (`project` as `--project` gave it).
#[must_use]
pub const fn offline_middleware(project: Option<PathBuf>) -> PolicyLockMiddleware {
    PolicyLockMiddleware {
        source: Source::Offline { project },
    }
}

// ---- Keys ---------------------------------------------------------------------

/// The locked setting `key` would change, folded (`pass`, `pass.relay`), or
/// `None` when it changes no locked setting. See the module docs for the
/// folding and why a typo is not matched.
#[must_use]
pub fn locked_key(key: &str) -> Option<String> {
    let parts: Vec<String> = key.split('.').map(fold).filter(|p| !p.is_empty()).collect();
    let (section, rest) = parts.split_first()?;
    // bn-24i0: a single locked setting ([`LOCKED_KEYS`]), or its whole section.
    if let Some(locked) = LOCKED_KEYS.iter().find(|k| {
        k.split_once('.')
            .is_some_and(|(s, setting)| s == section && rest.first().is_none_or(|r| r == setting))
    }) {
        return Some((*locked).to_owned());
    }
    if !LOCKED_SECTIONS.contains(&section.as_str()) {
        return None;
    }
    match rest.first() {
        None => Some(section.clone()),
        Some(setting) if section_has(section, setting) => Some(format!("{section}.{setting}")),
        Some(_) => None,
    }
}

fn fold(part: &str) -> String {
    part.trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim()
        .to_ascii_lowercase()
        .replace('_', "-")
}

/// Whether locked section `section` has a setting `setting`. Asked of the
/// section's own type, so a setting added to it later is locked with no edit
/// here.
fn section_has(section: &str, setting: &str) -> bool {
    match section {
        "pass" => is_field::<PassConfig>(setting),
        // A locked section this function does not know: everything in it.
        _ => true,
    }
}

fn is_field<T: DeserializeOwned>(name: &str) -> bool {
    let mut probe = Map::new();
    probe.insert(name.to_owned(), Value::Bool(true));
    serde_json::from_value::<T>(Value::Object(probe))
        .map_or_else(|e| !e.to_string().contains("unknown field"), |_| true)
}

/// The `pass.*` settings whose value in `config.toml` now differs from
/// `start`. Empty when the file cannot be read or is invalid: the `config
/// reload` handler reports that itself.
fn changed_keys(start: &PassConfig, project: &ProjectDir) -> Vec<String> {
    let Ok(config) = Config::load(&project.config_path()) else {
        return Vec::new();
    };
    let Ok(now) = config.section::<PassConfig>() else {
        return Vec::new();
    };
    let as_map = |p: &PassConfig| match serde_json::to_value(p) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    };
    let (start, now) = (as_map(start), as_map(&now));
    let mut keys: Vec<&String> = start.keys().chain(now.keys()).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .filter(|k| start.get(*k).unwrap_or(&Value::Null) != now.get(*k).unwrap_or(&Value::Null))
        .map(|k| format!("pass.{k}"))
        .collect()
}

// ---- Refusals -----------------------------------------------------------------

/// A command refused by the policy lock. Every variant is exit 4 with reason
/// [`REASON`] and fix [`FIX`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyLockError {
    /// A command refused whatever its arguments.
    #[error(
        "teapot {words} is refused: the policy is locked for this engine's life ({why}); \
         to change it, stop the engine and start it again"
    )]
    Command {
        /// The command's words.
        words: String,
        /// Why the policy is locked.
        why: String,
    },
    /// A `config set` or `config unset` of a locked setting.
    #[error(
        "teapot {words} {key} is refused: `{setting}` is locked for this engine's life \
         ({why}); stop the engine, change it, and start the engine again"
    )]
    Key {
        /// The command's words.
        words: String,
        /// The key as given.
        key: String,
        /// The locked setting it names.
        setting: String,
        /// Why the policy is locked.
        why: String,
    },
    /// A `config reload` of a `config.toml` whose locked settings changed.
    #[error(
        "teapot config reload is refused: config.toml now changes {keys}, which are locked \
         for this engine's life ({why}); the engine keeps the values it started with, and \
         the edit applies when the engine is started again"
    )]
    Reload {
        /// The changed settings.
        keys: String,
        /// Why the policy is locked.
        why: String,
    },
    /// `lua eval` without `--allow-eval`.
    #[error(
        "teapot lua eval is off while the policy is locked ({why}); start the engine with \
         --allow-eval to keep it"
    )]
    Eval {
        /// Why the policy is locked.
        why: String,
    },
    /// `scripts run` of a file outside the script directories.
    #[error(
        "teapot scripts run of a file outside the script directories is refused while the \
         policy is locked ({why}); put the file in .teapot/scripts/ and approve it with \
         `scripts trust`, or stop the engine and start it again"
    )]
    OutsideScripts {
        /// Why the policy is locked.
        why: String,
    },
    /// Whether a locked engine runs could not be told.
    #[error(
        "cannot tell whether a locked engine runs for this project ({0}), so this policy \
         change is refused"
    )]
    Unknown(String),
}

impl Failure for PolicyLockError {
    fn class(&self) -> ErrorClass {
        ErrorClass::Refused
    }

    fn reason(&self) -> &'static str {
        REASON
    }

    fn fix(&self) -> Option<teapot_api::registry::CommandLine> {
        Some(teapot_api::registry::CommandLine::fixed(FIX))
    }
}

// ---- Middleware ---------------------------------------------------------------

enum Source {
    /// A running engine's own lock.
    Engine {
        lock: PolicyLock,
        project: ProjectDir,
    },
    /// The CLI's own process: the lock of the engine running for the
    /// project, read from its marker at each locked command.
    Offline { project: Option<PathBuf> },
}

/// The lock in force for one invocation.
struct InForce {
    reasons: Vec<LockReason>,
    allow_eval: bool,
    start: PassConfig,
    project: ProjectDir,
}

/// The registry middleware that refuses [`LOCKED`] commands while the policy
/// is locked.
///
/// It runs before the destructive-level check, so a locked
/// `pass detach` is refused with exit 4 whether or not `--yes` was given, and
/// the audit log records the refusal with the pass in force.
pub struct PolicyLockMiddleware {
    source: Source,
}

impl std::fmt::Debug for PolicyLockMiddleware {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.source {
            Source::Engine { lock, .. } => f
                .debug_struct("PolicyLockMiddleware")
                .field("locked", &lock.is_locked())
                .finish_non_exhaustive(),
            Source::Offline { project } => f
                .debug_struct("PolicyLockMiddleware")
                .field("offline", project)
                .finish(),
        }
    }
}

impl PolicyLockMiddleware {
    fn in_force(&self) -> Result<Option<InForce>, PolicyLockError> {
        match &self.source {
            Source::Engine { lock, project } => Ok(lock.is_locked().then(|| InForce {
                reasons: lock.inner.reasons.clone(),
                allow_eval: lock.inner.allow_eval,
                start: lock.inner.start.clone(),
                project: project.clone(),
            })),
            Source::Offline { project } => {
                let Some(dir) = offline_dir(project.as_deref()) else {
                    return Ok(None);
                };
                Ok(live_marker(&dir)?.map(|m| InForce {
                    reasons: m.status.reasons,
                    allow_eval: m.status.allow_eval,
                    start: m.start,
                    project: dir,
                }))
            }
        }
    }
}

/// The `key` argument of `config set` and `config unset`.
fn key_arg<'a>(invocation: &'a Invocation<'_>) -> &'a str {
    invocation
        .args()
        .get("key")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn check(locked: &Locked, invocation: &Invocation<'_>, f: &InForce) -> Result<(), PolicyLockError> {
    let why = describe(&f.reasons);
    let words = locked.command.replace('.', " ");
    match locked.rule {
        Rule::Always => Err(PolicyLockError::Command { words, why }),
        Rule::UnlessAllowEval if f.allow_eval => Ok(()),
        Rule::UnlessAllowEval => Err(PolicyLockError::Eval { why }),
        Rule::PolicyKey => {
            let key = key_arg(invocation);
            locked_key(key).map_or(Ok(()), |setting| {
                Err(PolicyLockError::Key {
                    words,
                    key: key.to_owned(),
                    setting,
                    why,
                })
            })
        }
        Rule::InHandler => Ok(()),
        Rule::UnlessDryRun => {
            let dry_run = invocation.args().get("dry_run").and_then(Value::as_bool);
            if dry_run == Some(true) {
                Ok(())
            } else {
                Err(PolicyLockError::Command { words, why })
            }
        }
        Rule::PolicyKeysChanged => {
            let changed = changed_keys(&f.start, &f.project);
            if changed.is_empty() {
                Ok(())
            } else {
                Err(PolicyLockError::Reload {
                    keys: changed.join(", "),
                    why,
                })
            }
        }
    }
}

impl Middleware for PolicyLockMiddleware {
    fn before(&self, invocation: &Invocation<'_>) -> Result<(), CommandError> {
        let Some(locked) = rule_for(invocation.name()) else {
            return Ok(());
        };
        // A key outside the locked sections is never refused, so the lock
        // state is not even read for it.
        if locked.rule == Rule::PolicyKey && locked_key(key_arg(invocation)).is_none() {
            return Ok(());
        }
        if let Some(in_force) = self.in_force()? {
            check(locked, invocation, &in_force)?;
        }
        // bn-1s43: never from a script, locked or not (after the lock, so a
        // locked engine answers every client alike).
        if locked.command == "scripts.trust" && invocation.request.client.kind == ClientKind::Lua {
            return Err(CommandError::refused(
                NOT_FROM_SCRIPT,
                "teapot scripts trust cannot be called from a script: a person, or an agent outside the scripts, trusts project scripts",
            )
            .with_fix("teapot scripts trust --help"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
