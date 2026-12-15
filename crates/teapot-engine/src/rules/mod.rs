//! Match-and-replace rules (plan 3.1, 6.5):
//!
//! `block`, `map-remote`, `map-local`, `set-header`, `replace`, as the
//! pipeline's `StageSlot::Rules` stage ([`stage::RulesStage`]), configured in
//! `[[rules]]` (`teapot_store::config::rules`). Matched rules are recorded on
//! the flow as the tag `rule:<name>`.
//!
//! # The pieces
//!
//! - [`RuleSet`]: the rules of one `config.toml`, compiled once
//!   ([`RuleSet::compile`]): filters lowered, regexes built, `map-local`
//!   approvals looked up. A rule that cannot run (an unapproved `map-local`, a
//!   rule switched off, one whose filter or regex no longer compiles) is not
//!   loaded and is listed in [`RuleSet::disabled`] with its text and target,
//!   so `teapot rules` (bn-2us) and the start-up log can say so.
//! - [`Rules`]: the set in force, shared by the stage and the engine context
//!   (`EngineCtx::rules`). `teapot rules add|remove|enable|disable|approve`
//!   (bn-2us) saves `config.toml`, compiles the new set and calls
//!   [`Rules::replace`]; the next phase of every flow reads it.
//! - [`stage::RulesStage`]: the stage itself.
//!
//! # When each kind runs
//!
//! | kind | phase | effect |
//! |---|---|---|
//! | `block` | request headers | local `403` naming the rule; nothing sent |
//! | `map-local` | request headers | local answer from the approved file |
//! | `map-remote` | request headers | new destination and `Host` ([`map_remote`]) |
//! | `set-header` | request or response headers | header set or removed; streamed messages too |
//! | `replace` | request or response body (buffered only) | [`replace`] |
//!
//! A filter sees the message as it entered the rules stage. A rule with no
//! filter is `in:scope`. Rules run by `order`, then file position; the first
//! `block` or `map-local` that matches answers the request and ends the
//! stage.
//!
//! # Provenance (plan 6.5, decided 2026-11-19)
//!
//! An edit a rule makes to a request goes through the pipeline's
//! `RequestEdit`, so the pipeline sees it and the request becomes
//! originated: the scope gate and the pass gate check it at write time
//! (bn-1xl). Before a rule edits a request the stage checks scope itself, so
//! the local `403` names the rule as well as the host and the
//! `teapot scope add` that fixes it. A content edit (`set-header`, `replace`)
//! draws no allocator unit; a destination edit (`map-remote`, or a header
//! rule that changes `Host`, see `notes/m2-rules.md`) draws one, in the proxy
//! loop (`relay::http1`, from `FlowProvenance::spends_unit`). `block` and
//! `map-local` send nothing, so they need neither scope nor pass.
//!
//! Owner: bn-g4f.

pub mod map_local;
pub mod map_remote;
pub mod replace;
pub mod stage;

use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};

use teapot_core::filter::eval::Matcher;
use teapot_core::flow::Destination;
use teapot_store::config::rules::{Kind, Rule, Rules as RulesSection, Target};

use crate::approval::{self, ApprovalStore};

/// What a rule set needs from outside to compile: the project (for
/// relative `map-local` paths and the approval key) and the approval store.
#[derive(Debug, Clone, Copy)]
pub struct LoadContext<'a> {
    /// The project ID (the approval key, bn-1f9).
    pub project_id: &'a str,
    /// The project directory: relative `map-local` paths start here.
    pub project_root: &'a Path,
    /// Approvals kept outside the project.
    pub approvals: &'a ApprovalStore,
}

/// Why a configured rule is not running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisabledWhy {
    /// `enabled = false`.
    Off,
    /// A `map-local` rule with no approval for its text and file: its file
    /// is never read.
    Unapproved,
    /// The rule did not compile (it was checked when `config.toml` was read,
    /// so this means the file changed under the engine).
    Invalid(String),
}

/// A configured rule that is not running, for reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disabled {
    /// The rule's name.
    pub name: String,
    /// Its kind.
    pub kind: Kind,
    /// Its text, as the approval digests it ([`Rule::text`]).
    pub text: String,
    /// The file a `map-local` rule would read, normalized.
    pub target: Option<PathBuf>,
    /// Why.
    pub why: DisabledWhy,
}

impl Disabled {
    /// One line for the log and `rules list`.
    #[must_use]
    pub fn describe(&self) -> String {
        let why = match &self.why {
            DisabledWhy::Off => "switched off".to_owned(),
            DisabledWhy::Unapproved => format!(
                "not approved for this project, so its file is not read; approve it with `teapot rules approve {}`",
                teapot_api::shell::word(&self.name)
            ),
            DisabledWhy::Invalid(e) => format!("does not compile: {e}"),
        };
        let target = self
            .target
            .as_ref()
            .map_or_else(String::new, |t| format!(", {}", t.display()));
        format!(
            "rule `{}` ({}{target}) is disabled: {why}",
            self.name,
            self.kind.as_str()
        )
    }
}

/// What a compiled rule does.
#[derive(Debug, Clone)]
pub(crate) enum Action {
    Block,
    MapRemote(Destination),
    MapLocal(map_local::MapLocal),
    SetHeader {
        name: Vec<u8>,
        value: Option<Vec<u8>>,
    },
    Replace {
        target: Target,
        replace: replace::Replace,
    },
}

impl Action {
    /// True when the action changes a request that is then sent.
    pub(crate) const fn edits(&self) -> bool {
        matches!(
            self,
            Self::MapRemote(_) | Self::SetHeader { .. } | Self::Replace { .. }
        )
    }
}

/// One rule, compiled.
#[derive(Debug, Clone)]
pub(crate) struct Compiled {
    pub(crate) name: String,
    pub(crate) tag: String,
    pub(crate) matcher: Matcher,
    pub(crate) action: Action,
}

/// The rules of one `config.toml`, compiled (module docs).
#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    pub(crate) request_head: Vec<Compiled>,
    pub(crate) request_body: Vec<Compiled>,
    pub(crate) response_head: Vec<Compiled>,
    pub(crate) response_body: Vec<Compiled>,
    disabled: Vec<Disabled>,
    loaded: usize,
}

impl RuleSet {
    /// No rules.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Compiles `rules` (checked when `config.toml` was read). Never fails:
    /// a rule that cannot run is left out and listed in
    /// [`RuleSet::disabled`].
    #[must_use]
    pub fn compile(rules: &RulesSection, ctx: &LoadContext<'_>) -> Self {
        let mut set = Self::default();
        for rule in rules.in_order() {
            match compile_rule(rule, ctx) {
                Ok(compiled) => set.add(rule, &compiled),
                Err(disabled) => set.disabled.push(disabled),
            }
        }
        set
    }

    fn add(&mut self, rule: &Rule, compiled: &Compiled) {
        self.loaded += 1;
        let body = matches!(compiled.action, Action::Replace { .. });
        if rule.direction.requests() {
            let list = if body {
                &mut self.request_body
            } else {
                &mut self.request_head
            };
            list.push(compiled.clone());
        }
        if rule.direction.responses() {
            let list = if body {
                &mut self.response_body
            } else {
                &mut self.response_head
            };
            list.push(compiled.clone());
        }
    }

    /// The rules that are configured but not running.
    #[must_use]
    pub fn disabled(&self) -> &[Disabled] {
        &self.disabled
    }

    /// How many rules are running.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.loaded
    }

    /// True when no rule is running.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.loaded == 0
    }
}

fn compile_rule(rule: &Rule, ctx: &LoadContext<'_>) -> Result<Compiled, Disabled> {
    let disabled = |why, target| Disabled {
        name: rule.name.clone(),
        kind: rule.kind,
        text: rule.text(),
        target,
        why,
    };
    let invalid = |e: String| disabled(DisabledWhy::Invalid(e), None);
    if !rule.enabled {
        let target = rule
            .path
            .as_deref()
            .map(|p| map_local::target_path(p, ctx.project_root));
        return Err(disabled(DisabledWhy::Off, target));
    }
    rule.check().map_err(invalid)?;
    let filter = rule.filter.as_deref().unwrap_or(IMPLICIT_FILTER);
    let matcher = teapot_core::filter::parse(filter)
        .map(|f| Matcher::new(&f))
        .map_err(|e| invalid(format!("filter: {e}")))?;
    let action = match rule.kind {
        Kind::Block => Action::Block,
        Kind::MapRemote => {
            Action::MapRemote(rule.remote().ok_or_else(|| invalid("`to`".to_owned()))?)
        }
        Kind::MapLocal => {
            let written = rule.path.as_deref().unwrap_or_default();
            let target = map_local::target_path(written, ctx.project_root);
            let digest = approval::map_local_digest(&rule.text(), &target);
            if !ctx
                .approvals
                .is_approved(ctx.project_id, approval::Kind::MapLocal, &digest)
            {
                return Err(disabled(DisabledWhy::Unapproved, Some(target)));
            }
            Action::MapLocal(map_local::MapLocal::new(target, rule))
        }
        Kind::SetHeader => Action::SetHeader {
            name: rule.header.clone().unwrap_or_default().into_bytes(),
            value: rule.value.clone().map(String::into_bytes),
        },
        Kind::Replace => Action::Replace {
            target: rule.target.unwrap_or_default(),
            replace: replace::Replace::new(rule).map_err(invalid)?,
        },
    };
    Ok(Compiled {
        name: rule.name.clone(),
        tag: rule.tag(),
        matcher,
        action,
    })
}

/// The filter of a rule that has none (decided 2026-11-19).
pub const IMPLICIT_FILTER: &str = "in:scope";

/// The rule set in force, shared: clones see the same slot (module docs).
#[derive(Clone, Default)]
pub struct Rules {
    slot: Arc<RwLock<Arc<RuleSet>>>,
}

impl std::fmt::Debug for Rules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rules")
            .field("running", &self.current().len())
            .finish()
    }
}

impl Rules {
    /// A slot holding `set`.
    #[must_use]
    pub fn new(set: RuleSet) -> Self {
        Self {
            slot: Arc::new(RwLock::new(Arc::new(set))),
        }
    }

    /// Compiles `section` and logs every rule that is not running.
    #[must_use]
    pub fn load(section: &RulesSection, ctx: &LoadContext<'_>) -> Self {
        let set = RuleSet::compile(section, ctx);
        for disabled in set.disabled() {
            if disabled.why != DisabledWhy::Off {
                tracing::warn!("{}", disabled.describe());
            }
        }
        Self::new(set)
    }

    /// The set now. A phase keeps the `Arc` for its whole run.
    #[must_use]
    pub fn current(&self) -> Arc<RuleSet> {
        Arc::clone(&self.slot.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Puts `set` in force from the next phase on; returns the set it
    /// replaced. bn-2us calls this after saving `config.toml`.
    pub fn replace(&self, set: RuleSet) -> Arc<RuleSet> {
        let mut slot = self.slot.write().unwrap_or_else(PoisonError::into_inner);
        std::mem::replace(&mut *slot, Arc::new(set))
    }
}
