//! `--macro NAME --step N` before a job exists (`fuzz start`, `scan start`).
//!
//! Shared by bn-2ouu and bn-3w0b: the macro is loaded, the step checked, the
//! secrets it names read once, and step N built with a placeholder for every
//! reference, so its structure (its insertion points) and its method are
//! known before anything is sent. The job side is `crate::macros::step`.

use teapot_api::commands::fuzz::reasons;
use teapot_api::registry::CommandError;
use teapot_api::registry::{ArgClass, CommandLine};
use teapot_core::macros::Macro;
use teapot_core::session::SessionRef;
use teapot_store::export::redact::Redactor;
use teapot_store::macros::MacroDir;

use crate::clock::Clock as _;
use crate::engine::EngineCtx;
use crate::macros::run::{
    Built, Checked, StoreSecrets, build_placeholder, build_placeholder_as, check,
};

/// A macro step ready to be planned.
pub(crate) struct Loaded {
    /// The macro.
    pub(crate) mac: Macro,
    /// The step, from 1.
    pub(crate) step: usize,
    /// The secrets the macro names, read once.
    pub(crate) checked: Checked,
    /// Step N built with placeholders (nothing of a real value in it).
    pub(crate) built: Built,
    /// bn-1899: step N built with other placeholders: where it differs
    /// from `built`, a value is bound (`crate::scan::fresh::Route`).
    pub(crate) alt: Built,
    /// Its method, as rendered.
    pub(crate) method: String,
    /// Its request target, as rendered with placeholders.
    pub(crate) path: String,
}

/// Loads macro `name` and builds step `step_no` with placeholders, for a
/// `verb` (`fuzz`, `scan`) as `session`.
///
/// # Errors
///
/// The macro's load error, `bad-step` (no such step), the session's or a
/// secret's refusal from [`check`], `bad-macro` (step N cannot be built).
pub(crate) fn load(
    ctx: &EngineCtx,
    name: &str,
    step_no: u32,
    session: Option<&SessionRef>,
    verb: &str,
) -> Result<Loaded, CommandError> {
    let mac = MacroDir::of(&ctx.project)
        .load(name, &Redactor::standard())
        .map_err(|e| super::macros::load_error(name, &e))?
        .mac;
    let n = mac.steps.len();
    let step = step_no as usize;
    if step < 1 || step > n {
        return Err(CommandError::usage(
            reasons::BAD_STEP,
            format!("--step {step_no}: macro {name} has steps 1 to {n}"),
        )
        .with_fix(CommandLine::with_classed(
            "teapot macros show {}",
            &[(ArgClass::Filter, &name)],
        )));
    }
    let secrets = StoreSecrets(ctx.project.clone());
    let checked = check(&mac, session, ctx.sessions.sessions(), &secrets).map_err(|f| f.error)?;
    // The structure of step N (its insertion points), from a placeholder
    // render: nothing of its real values is read here.
    let now = ctx.clock.now_utc();
    let index = step - 1;
    let built = build_placeholder(index, &mac.steps[index], now).map_err(|e| {
        CommandError::usage(
            reasons::BAD_MACRO,
            format!(
                "step {step} of macro {name} has no request to {verb}: {}",
                e.message()
            ),
        )
        .with_fix(CommandLine::with_classed(
            "teapot macros show {}",
            &[(ArgClass::Filter, &name)],
        ))
    })?;
    let alt = build_placeholder_as(index, &mac.steps[index], now, b"y")
        .map_err(|e| CommandError::usage(reasons::BAD_MACRO, e.message().to_owned()))?;
    let (method, path) = built.request.line.as_ref().map_or_else(
        || (mac.steps[index].request.method.clone(), String::new()),
        |l| {
            (
                String::from_utf8_lossy(l.method.as_bytes()).into_owned(),
                String::from_utf8_lossy(l.target.as_bytes()).into_owned(),
            )
        },
    );
    Ok(Loaded {
        mac,
        step,
        checked,
        built,
        alt,
        method,
        path,
    })
}
