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
//! `-`, a `list:` payload source, a script name, a URL where the form takes
//! one) is left as it is.

use std::path::Path;

use serde_json::Value;
use teapot_core::fuzz::payloads::PayloadSpec;

use super::command::{ArgHint, CommandSpec, PathForm};

/// Whether a `scripts check` target is a file rather than a script name.
#[must_use]
pub fn looks_like_a_path(target: &str) -> bool {
    target.contains('/') || Path::new(target).extension().is_some_and(|x| x == "lua")
}

/// bn-1r35: whether `text` is a URL rather than a path: a scheme (a letter,
/// then letters, digits, `+`, `-` or `.`) and `://`. The `api import`
/// handler reads its argument by the same rule.
#[must_use]
pub fn looks_like_a_url(text: &str) -> bool {
    text.split_once("://").is_some_and(|(scheme, _)| {
        let mut chars = scheme.chars();
        chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    })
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
        PathForm::FileOrUrl => {
            (!looks_like_a_url(text) && relative(text)).then(|| absolute(text, cwd))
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

/// bn-1n7m: the first relative file argument of `spec` in `args`.
///
/// It is `(argument, value)`, leaving out the arguments named in `skip`.
/// Under `teapot --remote` a file argument names a file on the remote host,
/// so such a value is refused rather than made absolute here.
#[must_use]
pub fn first_relative<'a>(
    spec: &CommandSpec,
    args: &'a Value,
    skip: &[&str],
) -> Option<(&'static str, &'a str)> {
    let map = args.as_object()?;
    let root = Path::new("/");
    spec.args
        .iter()
        .filter(|hint| !skip.contains(&hint.name))
        .find_map(|hint| {
            let form = hint.path?;
            let values: Vec<&str> = match map.get(hint.name)? {
                Value::String(text) => vec![text.as_str()],
                Value::Array(items) => items.iter().filter_map(Value::as_str).collect(),
                _ => return None,
            };
            values
                .into_iter()
                .find(|text| resolve_value(form, text, root).is_some())
                .map(|text| (hint.name, text))
        })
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
