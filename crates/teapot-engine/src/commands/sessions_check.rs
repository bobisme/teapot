//! Handler of `sessions check` (`crate::sessions::logged_out`).
//!
//! The work is `crate::sessions::logged_out::check` (the one engine
//! function `t.sessions.check` calls too); this handler adds the dry run
//! (`logged_out::plan`), `--save` (the proposal written to
//! `[sessions.<name>] logged-out` with the atomic rewrite every config
//! command uses, then the running engine's copy of the session read again)
//! and the advice. Needs an engine: it sends.
//!
//! Owner: bn-2pcb (M4, notes/m4-layout.md). Types:
//! `teapot_api::commands::sessions_check`.

use asupersync::Cx;
use teapot_api::commands::sessions_check::{SessionCheck, SessionsCheck, SessionsCheckArgs};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply, reason};
use teapot_api::registry::{ArgClass, CommandLine};
use teapot_core::session::SessionName;
use teapot_store::config::sessions::{DeclareKeys, declare_keys};
use teapot_store::config::{Config, ConfigError, ConfigLock, SECTIONS};

use super::projects::existing;
use super::sessions::declare_refusal;
use crate::engine::EngineCtx;
use crate::sessions::logged_out::{self, Probe};

fn config_error(error: &ConfigError) -> CommandError {
    match error {
        ConfigError::Io { .. } => CommandError::system("config-unreadable", error.to_string()),
        _ => {
            CommandError::usage("config-invalid", error.to_string()).with_fix("teapot config path")
        }
    }
}

/// Writes `rule` as `[sessions.<name>] logged-out` and has the engine read
/// the session again.
async fn save(ctx: &EngineCtx, name: &str, rule: String) -> Result<(), CommandError> {
    let name = SessionName::new(name).map_err(|e| {
        CommandError::usage("bad-session-name", e.to_string()).with_fix("teapot sessions list")
    })?;
    ctx.run_mutation(move |ctx| {
        let path = existing(ctx)?.config_path();
        // bn-1yqm (review th-30yu3f): held from the read to the write.
        let _held = ConfigLock::acquire(&path).map_err(|e| config_error(&e))?;
        let mut config = Config::load_with(&path, SECTIONS).map_err(|e| config_error(&e))?;
        // bn-34z43: the one key, set in place; the rest of the table, its
        // comments and the other sessions stay as they are.
        declare_keys(
            &mut config,
            &name,
            &DeclareKeys {
                logged_out: Some(rule),
                ..DeclareKeys::default()
            },
        )
        .map_err(|e| declare_refusal(&e))?;
        config.validate().map_err(|e| config_error(&e))?;
        config.save().map_err(|e| config_error(&e))?;
        ctx.sessions.sessions().invalidate(Some(&name));
        Ok(())
    })
    .await
}

fn advise(check: &SessionCheck, save_asked: bool) -> Vec<Advice> {
    let mut advice = Vec::new();
    match (check.state.as_deref(), check.reason.as_deref()) {
        (Some("logged-out"), _) => advice.push(Advice::new(
            AdviceLevel::Warn,
            "logged-out",
            format!(
                "session {} is logged out: its answer matched `{}`; log it in again before sending as it",
                check.name,
                check.matched.as_deref().unwrap_or_default()
            ),
        )),
        (Some("unknown"), Some("blocked")) => advice.push(Advice::new(
            AdviceLevel::Warn,
            "blocked",
            format!(
                "the probe met {}, not the page, so the state is unknown",
                check.blocked.as_deref().unwrap_or("a challenge")
            ),
        )),
        (Some("unknown"), Some("probe-failed")) => advice.push(Advice::new(
            AdviceLevel::Warn,
            "probe-failed",
            "the probe got no complete answer, so the state is unknown; the flows say why",
        )),
        (Some("unknown"), Some("rule-invalid")) => advice.push(Advice::new(
            AdviceLevel::Warn,
            "rule-invalid",
            format!(
                "the session's logged-out rule cannot be used: {}",
                check.why.as_deref().unwrap_or_default()
            ),
        )),
        _ => {}
    }
    if check.rule_matches_anon == Some(false) {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "rule-misses-anon",
            "the rule does not match the answer to anon either, so it may never see a logged-out answer",
        ));
    }
    if let Some(rule) = &check.proposed {
        let (level, text) = if check.saved {
            (
                AdviceLevel::Info,
                format!("the proposed rule `{rule}` was written to config.toml"),
            )
        } else {
            (
                AdviceLevel::Info,
                format!("proposed rule `{rule}` (not written: --save writes it)"),
            )
        };
        advice.push(Advice::new(level, "proposed", text));
    } else if save_asked && !check.dry_run {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "nothing-to-save",
            "no rule was proposed, so nothing was written",
        ));
    }
    advice
}

impl Handler<EngineCtx> for SessionsCheck {
    async fn run(
        ctx: &EngineCtx,
        args: SessionsCheckArgs,
    ) -> Result<Reply<SessionCheck>, CommandError> {
        let mut probe = Probe::new(args.name.clone(), args.url.clone());
        probe.infer = args.infer || args.save;
        if args.dry_run {
            let plan = logged_out::plan(&ctx.sessions, &probe)?;
            let advice = advise(&plan, args.save);
            let mut reply = Reply::new(plan).advise(Advice::new(
                AdviceLevel::Info,
                "dry-run",
                "nothing was sent or spent; a check sends one GET as the session and one as anon (2 units), each judged by scope and the pass",
            ));
            for item in advice {
                reply = reply.advise(item);
            }
            return Ok(reply);
        }
        let cx = Cx::current().ok_or_else(|| {
            CommandError::system(reason::INTERNAL, "the check handler has no runtime context")
        })?;
        let mut check = logged_out::check(&cx, &ctx.sessions, &probe).await?;
        if args.save
            && let Some(rule) = check.proposed.clone()
        {
            save(ctx, &check.name, rule).await?;
            check.saved = true;
        }
        let next = check
            .session_flow
            .map(|flow| CommandLine::with_ids("teapot flows show {}", &[&flow]));
        let name = check.name.clone();
        let advice = advise(&check, args.save);
        let mut reply = Reply::new(check);
        for item in advice {
            reply = reply.advise(item);
        }
        reply = reply.next(CommandLine::with_classed(
            "teapot sessions show {}",
            &[(ArgClass::Filter, &name)],
        ));
        if let Some(next) = next {
            reply = reply.next(next);
        }
        Ok(reply)
    }
}
