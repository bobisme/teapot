//! bn-3mhv: relative file arguments, made absolute for an engine.
//!
//! An engine works in another directory than the caller, so it takes
//! absolute paths only (`absolute-path-needed`; that protects socket clients,
//! which have no working directory to give). The CLI, and the TUI `:` line,
//! make every file argument absolute against their own working directory
//! before the call. Which arguments name a file is read from the registry:
//! an [`ArgHint`](super::ArgHint) with a [`PathForm`]; nothing here knows a
//! command by name.
//!
//! Nothing is read or checked: a path that does not exist is the engine's
//! error, as before. A value that is not a path in its form (`--body` text,
//! `-`, a `list:` payload source, a script name) is left as it is. A URL is
//! never an argument with a path form.

use std::path::Path;

use serde_json::Value;
use teapot_core::fuzz::payloads::PayloadSpec;

use super::command::{ArgHint, CommandSpec, PathForm};

/// Whether a `scripts check` target is a file rather than a script name.
#[must_use]
pub fn looks_like_a_path(target: &str) -> bool {
    target.contains('/') || Path::new(target).extension().is_some_and(|x| x == "lua")
}

fn absolute(text: &str, cwd: &Path) -> String {
    cwd.join(text).to_string_lossy().into_owned()
}

/// `text` with its path resolved against `cwd`, in `form`; `None` when it is
/// not a relative path in that form.
#[must_use]
pub fn resolve_value(form: PathForm, text: &str, cwd: &Path) -> Option<String> {
    let relative = |p: &str| !p.is_empty() && !Path::new(p).is_absolute();
    match form {
        PathForm::File => relative(text).then(|| absolute(text, cwd)),
        PathForm::FileOrStdin => (text != "-" && relative(text)).then(|| absolute(text, cwd)),
        PathForm::AtFile => {
            let path = text.strip_prefix('@')?;
            (path != "-" && !path.starts_with('@') && relative(path))
                .then(|| format!("@{}", absolute(path, cwd)))
        }
        PathForm::SetAtFile => {
            let (location, value) = text.split_once('=')?;
            let resolved = resolve_value(PathForm::AtFile, value, cwd)?;
            Some(format!("{location}={resolved}"))
        }
        PathForm::PayloadSource => match PayloadSpec::parse(text) {
            Ok(PayloadSpec::File(path)) if path.is_relative() => Some(absolute(text, cwd)),
            _ => None,
        },
        PathForm::NameOrFile => {
            (looks_like_a_path(text) && relative(text)).then(|| absolute(text, cwd))
        }
    }
}

fn resolve_arg(
    hint: &ArgHint,
    form: PathForm,
    args: &mut serde_json::Map<String, Value>,
    cwd: &Path,
) {
    match args.get_mut(hint.name) {
        Some(Value::String(text)) => {
            if let Some(path) = resolve_value(form, text, cwd) {
                *text = path;
            }
        }
        Some(Value::Array(items)) => {
            for item in items {
                if let Value::String(text) = item
                    && let Some(path) = resolve_value(form, text, cwd)
                {
                    *text = path;
                }
            }
        }
        _ => {}
    }
}

/// Makes every file argument of `spec` in `args` absolute against `cwd`.
pub fn resolve_paths(spec: &CommandSpec, args: &mut Value, cwd: &Path) {
    let Some(map) = args.as_object_mut() else {
        return;
    };
    for hint in spec.args {
        if let Some(form) = hint.path {
            resolve_arg(hint, form, map, cwd);
        }
    }
}
