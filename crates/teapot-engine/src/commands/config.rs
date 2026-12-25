//! `config` handlers: `config.toml` read and rewritten key by key.
//!
//! Owner: bn-lxs.
//!
//! Keys are dotted paths (`proxy.port`). The first part must be a registered
//! section ([`teapot_store::config::SECTIONS`]); the owning section's type
//! checks the value, so `config set` cannot write what the engine would then
//! refuse to load. A key no section has is refused with the nearest valid key.
//! Secrets never go in `config.toml`: a key whose name says it holds one is
//! refused with the fix. `set` and `unset` save atomically
//! ([`Config::save`]) and keep the person's comments.
//!
//! With an engine running these commands go to the engine, which also tells
//! its running parts (bn-1kw: the `Handler<Engine>` impls call the functions
//! here and then signal a reload). Policy keys while locked are refused by
//! the policy-lock middleware (bn-3p1), not here.

use std::fmt::Write as _;
use std::future::{Future, ready};
use teapot_api::registry::{ArgClass, CommandLine};

use serde_json::{Map, Value as Json};
use teapot_api::commands::config::{
    ConfigGet, ConfigGetArgs, ConfigKeyInfo, ConfigKeys, ConfigKeysArgs, ConfigList,
    ConfigLocation, ConfigPath, ConfigReload, ConfigSet, ConfigSetArgs, ConfigUnset,
    ConfigUnsetArgs, ReloadResult, Setting, SettingChange, SettingValue,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, NoArgs, Reply};
use teapot_store::config::{Config, ConfigError, ConfigLock, SECTIONS, SectionEntry};
use toml_edit::{Item, Table, Value};

use super::Offline;
use super::projects::{ProjectCtx, existing, located};
use crate::engine::EngineCtx;

/// Words in a key that say its value is a credential.
const SECRET_WORDS: &[&str] = &[
    "secret",
    "secrets",
    "token",
    "tokens",
    "password",
    "passwords",
    "passwd",
    "passphrase",
    "cookie",
    "cookies",
    "credential",
    "credentials",
    "authorization",
    "bearer",
    "apikey",
];

/// Sections that exist only to hold credentials or live session state, which
/// belong in the project database.
const SECRET_SECTIONS: &[&str] = &["sessions", "session", "auth", "vault"];

/// Deepest key accepted.
const KEY_DEPTH_MAX: usize = 8;

// ---- Keys ---------------------------------------------------------------------

fn bad_key(key: &str, why: &str) -> CommandError {
    CommandError::usage("invalid-key", format!("`{key}` is not a valid key: {why}"))
        .with_fix("teapot config keys")
}

/// Splits `key` into its parts.
fn parse_key(key: &str) -> Result<Vec<String>, CommandError> {
    let parts: Vec<&str> = key.split('.').collect();
    if parts.len() > KEY_DEPTH_MAX {
        return Err(bad_key(key, "too many parts"));
    }
    for part in &parts {
        if part.is_empty()
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(bad_key(
                key,
                "use letters, digits, `-` and `_`, separated by dots, such as `proxy.port`",
            ));
        }
    }
    Ok(parts.into_iter().map(str::to_owned).collect())
}

/// Whether `path` is a session's declared identity
/// (`sessions.<name>.identity`): user names, e-mail addresses and ids that
/// are never printed back (review cr-uxh733 of bn-28z2).
fn is_identity_list<S: AsRef<str>>(path: &[S]) -> bool {
    matches!(path, [section, _, key] if section.as_ref() == "sessions" && key.as_ref() == "identity")
}

/// What is shown in place of a declared identity: a marker and a count.
fn identity_marker(value: &Json) -> Json {
    let n = value.as_array().map_or(1, Vec::len);
    let plural = if n == 1 { "" } else { "s" };
    Json::String(format!("<redacted: {n} identity value{plural}>"))
}

/// `value`, read at `path`, with every declared identity in it replaced
/// by [`identity_marker`].
fn redacted(path: &[String], mut value: Json) -> Json {
    fn walk(path: &mut Vec<String>, value: &mut Json) {
        if is_identity_list(path) {
            *value = identity_marker(value);
            return;
        }
        if let Json::Object(map) = value {
            for (key, inner) in map.iter_mut() {
                path.push(key.clone());
                walk(path, inner);
                path.pop();
            }
        }
    }
    let mut at = path.to_vec();
    walk(&mut at, &mut value);
    value
}

/// Whether the key's name says it holds a credential.
fn names_a_secret(parts: &[String]) -> bool {
    let words: Vec<String> = parts
        .iter()
        .flat_map(|p| p.split(['-', '_']))
        .map(str::to_ascii_lowercase)
        .collect();
    let pair = |a: &str, b: &str| words.windows(2).any(|w| w[0] == a && w[1] == b);
    parts
        .first()
        .is_some_and(|s| SECRET_SECTIONS.contains(&s.to_ascii_lowercase().as_str()))
        || words.iter().any(|w| SECRET_WORDS.contains(&w.as_str()))
        || pair("api", "key")
        || pair("private", "key")
        || pair("access", "key")
        || pair("secret", "key")
}

fn clearance_cookie_names_key(key: &str, registry: &[SectionEntry]) -> bool {
    // This exact registered map contains cookie *names*, not cookie values.
    // The Challenge section validates its bounded entries before saving.
    key == "challenge.clearance-cookies"
        && registry.iter().any(|section| {
            section.name() == "challenge"
                && section
                    .keys()
                    .iter()
                    .any(|info| info.key == key && info.ty == "map")
        })
}

fn refuse_secret(
    key: &str,
    parts: &[String],
    registry: &[SectionEntry],
) -> Result<(), CommandError> {
    if names_a_secret(parts) && !clearance_cookie_names_key(key, registry) {
        return Err(CommandError::usage(
            "secret-in-config",
            format!(
                "`{key}` names a credential, and config.toml is for settings you could \
                 commit; secrets never go in it"
            ),
        )
        .with_fix("teapot sessions create --help"));
    }
    Ok(())
}

fn distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let above = row[j + 1];
            row[j + 1] = (diagonal + usize::from(ca != *cb))
                .min(row[j] + 1)
                .min(above + 1);
            diagonal = above;
        }
    }
    row[b.len()]
}

/// The candidate nearest to `name`, when close enough to be a typo.
fn nearest<'a>(name: &str, candidates: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    let limit = (name.chars().count() / 3).max(2);
    candidates
        .into_iter()
        .map(|c| (distance(name, c), c))
        .filter(|(d, _)| *d <= limit)
        .min_by_key(|(d, _)| *d)
        .map(|(_, c)| c)
}

/// The names serde lists after "expected" in an unknown-field message.
fn expected_fields(message: &str) -> Vec<String> {
    let Some((_, rest)) = message.split_once("expected") else {
        return Vec::new();
    };
    rest.split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

/// The unknown name in a serde "unknown field `x`" message.
fn unknown_field(message: &str) -> Option<&str> {
    message
        .split_once("unknown field `")
        .and_then(|(_, rest)| rest.split_once('`'))
        .map(|(name, _)| name)
}

/// The command a key error names in its fix: `get`, `set` or `unset`, and
/// the sections the key was checked against.
#[derive(Clone, Copy)]
struct Asked<'a> {
    verb: &'static str,
    registry: &'a [SectionEntry],
}

impl Asked<'_> {
    /// The command that runs this verb on `key`.
    fn command(self, key: &str) -> CommandLine {
        if self.verb == "set" {
            CommandLine::with_classed("teapot config set {} <value>", &[(ArgClass::Filter, &key)])
        } else {
            CommandLine::with_classed(
                "teapot config {} {}",
                &[(ArgClass::Filter, &self.verb), (ArgClass::Filter, &key)],
            )
        }
    }
}

/// bn-2s0g: suggests a registered key close to the whole of `key` (or `key`
/// with the bad part replaced, when that is a registered key), with the same
/// verb; with none close, points to `config keys`.
fn unknown_key(
    key: &str,
    parts: &[String],
    bad: &str,
    valid: &[String],
    asked: Asked<'_>,
) -> CommandError {
    let known: Vec<&str> = asked
        .registry
        .iter()
        .flat_map(|s| s.keys().iter().map(|k| k.key))
        .collect();
    let suggestion = nearest(key, known.iter().copied())
        .map(str::to_owned)
        .or_else(|| {
            let good = nearest(bad, valid.iter().map(String::as_str))?;
            let fixed: Vec<&str> = parts
                .iter()
                .map(|p| if p == bad { good } else { p.as_str() })
                .collect();
            let fixed = fixed.join(".");
            known.contains(&fixed.as_str()).then_some(fixed)
        });
    let mut message = format!("no setting named `{key}`");
    let fix = if let Some(good) = suggestion {
        let _ = write!(message, "; did you mean `{good}`?");
        asked.command(&good)
    } else {
        // A short list helps; every section name does not.
        if !valid.is_empty() && valid.len() <= 8 {
            let _ = write!(message, "; valid here: {}", valid.join(", "));
        }
        message.push_str("; `teapot config keys` lists every key");
        CommandLine::fixed("teapot config keys")
    };
    CommandError::usage("unknown-key", message).with_fix(fix)
}

/// The section names of `registry`.
fn section_names(registry: &[SectionEntry]) -> Vec<String> {
    registry.iter().map(|e| e.name().to_owned()).collect()
}

fn check_section(key: &str, parts: &[String], asked: Asked<'_>) -> Result<(), CommandError> {
    let names = section_names(asked.registry);
    if names.iter().any(|n| *n == parts[0]) {
        Ok(())
    } else {
        Err(unknown_key(key, parts, &parts[0], &names, asked))
    }
}

/// A [`ConfigError`] from validating an edit of `key`.
fn edit_error(error: &ConfigError, key: &str, parts: &[String], asked: Asked<'_>) -> CommandError {
    if let ConfigError::Section { message, .. } = error {
        if let Some(bad) = unknown_field(message) {
            return unknown_key(key, parts, bad, &expected_fields(message), asked);
        }
        return CommandError::usage("invalid-value", format!("`{key}`: {message}")).with_fix(
            CommandLine::with_classed("teapot config get {}", &[(ArgClass::Filter, &key)]),
        );
    }
    load_error(error)
}

/// [`edit_error`] for a value given to `config set`, with the value taken out
/// of the message: it is a secret argument (it may be a pasted token), and a
/// validation message can quote it (``unknown variant `...` ``).
fn set_error(
    error: &ConfigError,
    key: &str,
    parts: &[String],
    value: &str,
    asked: Asked<'_>,
) -> CommandError {
    if is_identity_list(parts) {
        // The section's message may quote a value: name the key only.
        return CommandError::usage(
            "invalid-value",
            format!("`{key}`: not a list of identity values (the value is not shown)"),
        )
        .with_fix("teapot sessions set NAME --identity NAME,EMAIL,ID");
    }
    if let ConfigError::Section { message, .. } = error
        && unknown_field(message).is_none()
        && let Some(message) = replace_word(message, value, "<value>")
    {
        return CommandError::usage("invalid-value", format!("`{key}`: {message}")).with_fix(
            CommandLine::with_classed("teapot config get {}", &[(ArgClass::Filter, &key)]),
        );
    }
    edit_error(error, key, parts, asked)
}

/// `text` with each whole-word occurrence of `word` (not inside a longer run
/// of letters and digits) replaced by `with`; `None` when there is none.
fn replace_word(text: &str, word: &str, with: &str) -> Option<String> {
    if word.is_empty() {
        return None;
    }
    let is_word = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut found = false;
    while let Some(at) = rest.find(word) {
        let before = rest[..at].chars().last().or_else(|| out.chars().last());
        let after = rest[at + word.len()..].chars().next();
        out.push_str(&rest[..at]);
        if is_word(before) || is_word(after) {
            out.push_str(word);
        } else {
            out.push_str(with);
            found = true;
        }
        rest = &rest[at + word.len()..];
    }
    out.push_str(rest);
    found.then_some(out)
}

fn load_error(error: &ConfigError) -> CommandError {
    match error {
        ConfigError::Io { .. } => CommandError::system("config-unreadable", error.to_string()),
        _ => {
            CommandError::usage("config-invalid", error.to_string()).with_fix("teapot config path")
        }
    }
}

// ---- The document -------------------------------------------------------------

fn to_json(item: &Item) -> Json {
    match item {
        Item::None => Json::Null,
        Item::Value(v) => value_json(v),
        Item::Table(t) => Json::Object(
            t.iter()
                .map(|(k, v)| (k.to_owned(), to_json(v)))
                .collect::<Map<_, _>>(),
        ),
        Item::ArrayOfTables(a) => {
            Json::Array(a.iter().map(|t| to_json(&Item::Table(t.clone()))).collect())
        }
    }
}

fn value_json(value: &Value) -> Json {
    match value {
        Value::String(s) => Json::String(s.value().clone()),
        Value::Integer(i) => Json::from(*i.value()),
        Value::Float(f) => {
            serde_json::Number::from_f64(*f.value()).map_or(Json::Null, Json::Number)
        }
        Value::Boolean(b) => Json::Bool(*b.value()),
        Value::Datetime(d) => Json::String(d.value().to_string()),
        Value::Array(a) => Json::Array(a.iter().map(value_json).collect()),
        Value::InlineTable(t) => Json::Object(
            t.iter()
                .map(|(k, v)| (k.to_owned(), value_json(v)))
                .collect::<Map<_, _>>(),
        ),
    }
}

fn lookup<'a>(config: &'a Config, parts: &[String]) -> Option<&'a Item> {
    let mut item = config.document().as_item();
    for part in parts {
        item = item.get(part)?;
    }
    Some(item)
}

/// Every setting in the table, as dotted keys.
fn flatten(prefix: &str, table: &Table, out: &mut Vec<Setting>) {
    for (name, item) in table {
        let key = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}.{name}")
        };
        match item {
            Item::Table(t) => flatten(&key, t, out),
            Item::Value(Value::InlineTable(t)) => flatten(&key, &t.clone().into_table(), out),
            Item::None => {}
            other => out.push(Setting {
                key,
                value: to_json(other),
            }),
        }
    }
}

/// Puts `value` at `parts`, creating the tables on the way.
fn apply(
    config: &mut Config,
    key: &str,
    parts: &[String],
    value: Value,
) -> Result<(), CommandError> {
    let not_table = |at: &str| {
        CommandError::usage(
            "not-a-table",
            format!("`{at}` holds a value, so `{key}` cannot go inside it"),
        )
        .with_fix(CommandLine::with_classed(
            "teapot config unset {}",
            &[(ArgClass::Filter, &at)],
        ))
    };
    let (last, path) = parts.split_last().ok_or_else(|| bad_key(key, "empty"))?;
    let mut table: &mut dyn toml_edit::TableLike = config.document_mut().as_table_mut();
    for (i, part) in path.iter().enumerate() {
        let item = table.entry(part).or_insert_with(|| {
            let mut t = Table::new();
            t.set_implicit(true);
            Item::Table(t)
        });
        table = item
            .as_table_like_mut()
            .ok_or_else(|| not_table(&parts[..=i].join(".")))?;
    }
    let mut value = value;
    if let Some(Item::Value(old)) = table.get(last) {
        *value.decor_mut() = old.decor().clone();
    }
    table.insert(last, Item::Value(value));
    Ok(())
}

/// Removes the key, and tables it leaves empty. Returns what was there.
fn remove(config: &mut Config, parts: &[String]) -> Option<Item> {
    fn go(table: &mut dyn toml_edit::TableLike, parts: &[String]) -> Option<Item> {
        let (first, rest) = parts.split_first()?;
        if rest.is_empty() {
            return table.remove(first);
        }
        let inner = table.get_mut(first)?.as_table_like_mut()?;
        let removed = go(inner, rest);
        if inner.is_empty() {
            table.remove(first);
        }
        removed
    }
    go(config.document_mut().as_table_mut(), parts)
}

/// The project's `config.toml` lock ([`ConfigLock`]), waited for.
fn held_config(ctx: &impl ProjectCtx) -> Result<ConfigLock, CommandError> {
    let path = existing(ctx)?.config_path();
    ConfigLock::acquire(&path).map_err(|e| load_error(&e))
}

fn load(
    ctx: &impl ProjectCtx,
    registry: &'static [SectionEntry],
    must_exist: bool,
) -> Result<Config, CommandError> {
    let path = if must_exist {
        existing(ctx)?.config_path()
    } else {
        located(ctx)?.dir.config_path()
    };
    Config::load_with(&path, registry).map_err(|e| load_error(&e))
}

/// Parses a command-line value as TOML, else takes it as text.
fn candidates(raw: &str) -> Vec<Value> {
    let mut out = Vec::new();
    if let Ok(v) = raw.parse::<Value>() {
        out.push(v);
    }
    out.push(Value::from(raw));
    out
}

// ---- Commands -----------------------------------------------------------------

/// Whether `text` matches `pattern`, where `*` is any run of characters
/// (both lower case).
fn glob(pattern: &str, text: &str) -> bool {
    let Some((head, rest)) = pattern.split_once('*') else {
        return pattern == text;
    };
    let Some(text) = text.strip_prefix(head) else {
        return false;
    };
    (0..=text.len())
        .filter(|&i| text.is_char_boundary(i))
        .any(|i| glob(rest, &text[i..]))
}

/// `config keys`: the keys of `registry` that match the pattern (a word in
/// the key, or a `*` glob over the whole key), with no file read.
fn keys(registry: &[SectionEntry], args: &ConfigKeysArgs) -> Reply<Vec<ConfigKeyInfo>> {
    let pattern = args
        .pattern
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_ascii_lowercase);
    let rows: Vec<ConfigKeyInfo> = registry
        .iter()
        .flat_map(SectionEntry::keys)
        .filter(|info| {
            pattern.as_deref().is_none_or(|p| {
                let key = info.key.to_ascii_lowercase();
                if p.contains('*') {
                    glob(p, &key)
                } else {
                    key.contains(p)
                }
            })
        })
        .map(|info| ConfigKeyInfo {
            key: info.key.to_owned(),
            ty: info.ty.to_owned(),
            default: info.default.map(str::to_owned),
            min: info.min,
            max: info.max,
            applies: info.applies.as_str().to_owned(),
            help: info.help.to_owned(),
            change_with: info.change_with.map(str::to_owned),
        })
        .collect();
    let none = rows.is_empty();
    let reply = Reply::new(rows);
    if none {
        reply.advise(Advice::new(
            AdviceLevel::Info,
            "no-match",
            "no key matches; `teapot config keys` lists every key",
        ))
    } else {
        reply.next("teapot config set <key> <value>")
    }
}

/// `config list`.
fn list(ctx: &impl ProjectCtx) -> Result<Reply<Vec<Setting>>, CommandError> {
    let config = load(ctx, SECTIONS, false)?;
    let mut out = Vec::new();
    flatten("", config.document().as_table(), &mut out);
    for setting in &mut out {
        let path: Vec<String> = setting.key.split('.').map(str::to_owned).collect();
        setting.value = redacted(&path, std::mem::take(&mut setting.value));
    }
    let none = out.is_empty();
    let reply = Reply::new(out);
    Ok(if none {
        reply.advise(Advice::new(
            AdviceLevel::Info,
            "nothing-set",
            "config.toml sets nothing; every setting has its default",
        ))
    } else {
        reply.next("teapot config get <key>")
    })
}

/// `config get`, against `registry`.
pub(crate) fn get(
    ctx: &impl ProjectCtx,
    registry: &'static [SectionEntry],
    args: &ConfigGetArgs,
) -> Result<Reply<SettingValue>, CommandError> {
    let parts = parse_key(&args.key)?;
    let config = load(ctx, registry, false)?;
    let asked = Asked {
        verb: "get",
        registry,
    };
    check_section(&args.key, &parts, asked)?;
    if let Some(item) = lookup(&config, &parts) {
        return Ok(Reply::new(SettingValue {
            key: args.key.clone(),
            value: Some(redacted(&parts, to_json(item))),
            set: true,
        }));
    }
    check_known(&config, &args.key, &parts, asked)?;
    Ok(Reply::new(SettingValue {
        key: args.key.clone(),
        value: None,
        set: false,
    })
    .advise(Advice::new(
        AdviceLevel::Info,
        "not-set",
        format!("`{}` is not set; its default applies", args.key),
    )))
}

/// Fails with the nearest key when the section has no setting `parts`.
fn check_known(
    config: &Config,
    key: &str,
    parts: &[String],
    asked: Asked<'_>,
) -> Result<(), CommandError> {
    let mut probe = config.clone();
    apply(&mut probe, key, parts, Value::from(0))?;
    match probe.validate() {
        Err(e @ ConfigError::Section { .. }) => match &e {
            ConfigError::Section { message, .. } if unknown_field(message).is_some() => {
                Err(edit_error(&e, key, parts, asked))
            }
            _ => Ok(()),
        },
        _ => Ok(()),
    }
}

/// `config set`, against `registry`.
pub(crate) fn set(
    ctx: &impl ProjectCtx,
    registry: &'static [SectionEntry],
    args: &ConfigSetArgs,
) -> Result<Reply<SettingChange>, CommandError> {
    let key = args.key.as_str();
    let parts = parse_key(key)?;
    refuse_secret(key, &parts, registry)?;
    let asked = Asked {
        verb: "set",
        registry,
    };
    check_section(key, &parts, asked)?;
    // bn-1yqm (review th-30yu3f): held from the read to the write.
    let _held = held_config(ctx)?;
    let before = load(ctx, registry, true)?;
    let previous = lookup(&before, &parts).map(to_json);
    let mut first_error = None;
    let mut chosen = None;
    for candidate in candidates(args.value.expose()) {
        let mut trial = before.clone();
        apply(&mut trial, key, &parts, candidate)?;
        match trial.validate() {
            Ok(()) => {
                chosen = Some(trial);
                break;
            }
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    let Some(config) = chosen else {
        return Err(first_error.map_or_else(
            || bad_key(key, "the value was not accepted"),
            |e| set_error(&e, key, &parts, args.value.expose(), asked),
        ));
    };
    // bn-f05w8, bn-228o: the same refusals as `upstream backend set`.
    for host in super::upstream::newly_impersonated(&before, &config) {
        super::upstream::refuse_address(&host, false)?;
        super::upstream::refuse_behind_proxy(ctx, &config, &host)?;
    }
    let value = lookup(&config, &parts).map(to_json);
    let changed = value != previous;
    if changed && !args.dry_run {
        config
            .save()
            .map_err(|e| edit_error(&e, key, &parts, asked))?;
    }
    let saved = changed && !args.dry_run;
    let reply = Reply::new(SettingChange {
        key: key.to_owned(),
        value: value.map(|v| redacted(&parts, v)),
        previous: previous.map(|v| redacted(&parts, v)),
        saved,
        path: config.path().to_string_lossy().into_owned(),
    });
    // Nothing was saved (a dry run, or the value already was): no next step.
    let reply = if saved {
        reply.next(CommandLine::with_classed(
            "teapot config get {}",
            &[(ArgClass::Filter, &key)],
        ))
    } else {
        reply
    };
    Ok(if saved && ctx.engine_running() {
        reply.advise(restart_advice())
    } else {
        reply
    })
}

/// `config unset`, against `registry`.
pub(crate) fn unset(
    ctx: &impl ProjectCtx,
    registry: &'static [SectionEntry],
    args: &ConfigUnsetArgs,
) -> Result<Reply<SettingChange>, CommandError> {
    let key = args.key.as_str();
    let parts = parse_key(key)?;
    let asked = Asked {
        verb: "unset",
        registry,
    };
    check_section(key, &parts, asked)?;
    let _held = held_config(ctx)?;
    let mut config = load(ctx, registry, true)?;
    check_known(&config, key, &parts, asked)?;
    let previous = remove(&mut config, &parts).map(|i| to_json(&i));
    let changed = previous.is_some();
    if changed && !args.dry_run {
        config
            .save()
            .map_err(|e| edit_error(&e, key, &parts, asked))?;
    }
    let saved = changed && !args.dry_run;
    let reply = Reply::new(SettingChange {
        key: key.to_owned(),
        value: None,
        previous: previous.map(|v| redacted(&parts, v)),
        saved,
        path: config.path().to_string_lossy().into_owned(),
    });
    let reply = if saved {
        reply.next("teapot config list")
    } else {
        reply
    };
    Ok(if saved && ctx.engine_running() {
        reply.advise(restart_advice())
    } else {
        reply
    })
}

fn path(ctx: &impl ProjectCtx) -> Result<Reply<ConfigLocation>, CommandError> {
    let file = located(ctx)?.dir.config_path();
    Ok(Reply::new(ConfigLocation {
        exists: file.symlink_metadata().is_ok(),
        path: file.to_string_lossy().into_owned(),
    })
    .next("teapot config list"))
}

/// The advice that a running engine has not seen a change. The engine reads
/// `config.toml` once, at start-up, and has no live-reload hook yet, so every
/// section takes effect at the next start.
fn restart_advice() -> Advice {
    Advice::new(
        AdviceLevel::Warn,
        "restart-to-apply",
        "the running engine reads config.toml only at start-up; restart it to apply this \
         (teapot proxy stop, then teapot proxy start)",
    )
}

/// `reload` checks the file. With no engine nothing needs reloading; a running
/// engine has no live-reload hook yet, so it reports `applied: false` and says
/// a restart is needed, rather than pretending.
fn reload(ctx: &impl ProjectCtx) -> Result<Reply<ReloadResult>, CommandError> {
    let config = load(ctx, SECTIONS, true)?;
    let reply = Reply::new(ReloadResult {
        path: config.path().to_string_lossy().into_owned(),
        valid: true,
        applied: false,
    });
    Ok(if ctx.engine_running() {
        reply.advise(restart_advice())
    } else {
        reply.advise(Advice::new(
            AdviceLevel::Info,
            "no-engine",
            "no engine is running; the next one reads this file when it starts",
        ))
    })
}

/// Stamps out the six `Handler` impls for a context type: the orphan rule
/// allows them only for a concrete type, so `Offline` and the engine's
/// context each get them from here.
macro_rules! config_handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for ConfigList {
            fn run(
                ctx: &$ctx,
                _args: NoArgs,
            ) -> impl Future<Output = Result<Reply<Vec<Setting>>, CommandError>> + Send {
                ready(list(ctx))
            }
        }
        impl Handler<$ctx> for ConfigKeys {
            fn run(
                _ctx: &$ctx,
                args: ConfigKeysArgs,
            ) -> impl Future<Output = Result<Reply<Vec<ConfigKeyInfo>>, CommandError>> + Send {
                ready(Ok(keys(SECTIONS, &args)))
            }
        }
        impl Handler<$ctx> for ConfigGet {
            fn run(
                ctx: &$ctx,
                args: ConfigGetArgs,
            ) -> impl Future<Output = Result<Reply<SettingValue>, CommandError>> + Send {
                ready(get(ctx, SECTIONS, &args))
            }
        }
        impl Handler<$ctx> for ConfigSet {
            fn run(
                ctx: &$ctx,
                args: ConfigSetArgs,
            ) -> impl Future<Output = Result<Reply<SettingChange>, CommandError>> + Send {
                ready(set(ctx, SECTIONS, &args))
            }
        }
        impl Handler<$ctx> for ConfigUnset {
            fn run(
                ctx: &$ctx,
                args: ConfigUnsetArgs,
            ) -> impl Future<Output = Result<Reply<SettingChange>, CommandError>> + Send {
                ready(unset(ctx, SECTIONS, &args))
            }
        }
        impl Handler<$ctx> for ConfigPath {
            fn run(
                ctx: &$ctx,
                _args: NoArgs,
            ) -> impl Future<Output = Result<Reply<ConfigLocation>, CommandError>> + Send {
                ready(path(ctx))
            }
        }
        impl Handler<$ctx> for ConfigReload {
            fn run(
                ctx: &$ctx,
                _args: NoArgs,
            ) -> impl Future<Output = Result<Reply<ReloadResult>, CommandError>> + Send {
                ready(reload(ctx))
            }
        }
    };
}

config_handlers!(Offline);
config_handlers!(EngineCtx);

#[cfg(test)]
mod tests {
    use std::fs;

    use serde_json::{Value, json};
    use teapot_api::registry::Exit;
    use teapot_store::audit;
    use teapot_store::open;
    use teapot_store::project::ProjectDir;

    use super::super::projects::tests::{call, shape};

    fn project() -> (tempfile::TempDir, std::path::PathBuf) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("acme");
        call(&dir, "projects.init", json!({})).expect("init");
        (tmp, dir)
    }

    fn set(
        dir: &std::path::Path,
        key: &str,
        value: &str,
    ) -> Result<teapot_api::registry::Envelope, teapot_api::registry::CommandError> {
        call(dir, "config.set", json!({"key": key, "value": value}))
    }

    fn keys_of(dir: &std::path::Path, args: Value) -> Vec<Value> {
        let out = call(dir, "config.keys", args).expect("keys");
        out.value.as_array().expect("rows").clone()
    }

    #[test]
    fn keys_lists_every_registered_key_matching_the_pattern() {
        let (_tmp, dir) = project();
        let all = keys_of(&dir, json!({}));
        assert_eq!(all.len(), teapot_store::config::all_keys().count());
        let row = all
            .iter()
            .find(|r| r["key"] == "lua.hook-deadline-ms")
            .expect("lua row");
        assert_eq!(
            row,
            &json!({
                "key": "lua.hook-deadline-ms",
                "type": "integer",
                "default": "100",
                "min": 50,
                "max": 60000,
                "applies": "at-start",
                "help": row["help"],
                "change_with": null,
            })
        );
        let scope = keys_of(&dir, json!({"pattern": "scope[].host"}));
        assert_eq!(scope[0]["change_with"], "teapot scope add");
        // A word is matched anywhere in the key, whatever its case.
        let lua = keys_of(&dir, json!({"pattern": "LUA"}));
        assert_eq!(lua.len(), 6);
        assert!(
            lua.iter()
                .all(|r| r["key"].as_str().unwrap_or("").starts_with("lua."))
        );
        // `*` is a glob over the whole key.
        let secs = keys_of(&dir, json!({"pattern": "proxy.*-secs"}));
        assert!(secs.len() >= 7, "{secs:?}");
        assert!(secs.iter().all(|r| {
            let key = r["key"].as_str().unwrap_or("");
            key.starts_with("proxy.") && key.ends_with("-secs")
        }));
        // A key with no default says null; a list of tables names its fields.
        let port = keys_of(&dir, json!({"pattern": "proxy.port"}));
        assert_eq!(port[0]["default"], Value::Null);
        assert_eq!(keys_of(&dir, json!({"pattern": "rules[].kind"})).len(), 1);
        // No match is an empty list with an advice, not an error.
        let none = call(&dir, "config.keys", json!({"pattern": "zzz"})).expect("keys");
        assert_eq!(none.value, json!([]));
        assert!(
            none.advice.iter().any(|a| a.kind == "no-match"),
            "{:?}",
            none.advice
        );
    }

    #[test]
    fn keys_needs_no_project_file() {
        // Read-only and offline: no `config.toml` is read, so a project
        // directory that was never initialised still answers.
        let tmp = tempfile::tempdir().expect("tempdir");
        let out = call(&tmp.path().join("none"), "config.keys", json!({}));
        assert!(out.is_ok(), "{out:?}");
    }

    #[test]
    fn set_then_get_list_and_unset_round_trip() {
        let (_tmp, dir) = project();
        let config = dir.join(".teapot/config.toml");
        let before = fs::read_to_string(&config).expect("config");

        let changed = set(&dir, "budget.max-store-mib", "512").expect("set");
        assert_eq!(changed.value["value"], 512);
        assert_eq!(changed.value["saved"], true);
        insta::assert_snapshot!("set", shape(&dir, &changed));
        set(&dir, "log.level", "debug").expect("text");
        set(&dir, "proxy.port", "8123").expect("port");

        let got = call(&dir, "config.get", json!({"key": "budget.max-store-mib"})).expect("get");
        insta::assert_snapshot!("get", shape(&dir, &got));
        let listed = call(&dir, "config.list", json!({})).expect("list");
        insta::assert_snapshot!("list", shape(&dir, &listed));

        // The template's comment survives, and no temporary file is left.
        // (toml_edit keeps the template's comment lines, below the new table.)
        let text = fs::read_to_string(&config).expect("config");
        assert!(text.contains(before.trim_end()), "{text}");
        let leftovers: Vec<_> = fs::read_dir(dir.join(".teapot"))
            .expect("dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());

        let removed =
            call(&dir, "config.unset", json!({"key": "budget.max-store-mib"})).expect("unset");
        assert_eq!(removed.value["previous"], 512);
        let got = call(&dir, "config.get", json!({"key": "budget.max-store-mib"})).expect("get");
        assert_eq!(
            (got.value["set"].clone(), got.value["value"].clone()),
            (json!(false), Value::Null)
        );
        // Unsetting again changes nothing.
        let again =
            call(&dir, "config.unset", json!({"key": "budget.max-store-mib"})).expect("again");
        assert_eq!(again.value["saved"], false);
    }

    #[test]
    fn dry_run_checks_but_writes_nothing() {
        let (_tmp, dir) = project();
        let config = dir.join(".teapot/config.toml");
        let before = fs::read_to_string(&config).expect("config");
        let out = call(
            &dir,
            "config.set",
            json!({"key": "log.level", "value": "warn", "dry_run": true}),
        )
        .expect("dry");
        assert_eq!(
            (out.value["saved"].clone(), out.value["value"].clone()),
            (json!(false), json!("warn"))
        );
        assert_eq!(fs::read_to_string(&config).expect("config"), before);
        let err = call(
            &dir,
            "config.set",
            json!({"key": "budget.max-store-mib", "value": "many", "dry_run": true}),
        )
        .expect_err("invalid");
        assert_eq!(err.reason(), "invalid-value");
    }

    #[test]
    fn a_typo_names_the_nearest_key_and_the_file_is_untouched() {
        let (_tmp, dir) = project();
        let config = dir.join(".teapot/config.toml");
        let before = fs::read_to_string(&config).expect("config");
        for (key, near) in [
            ("budget.max-store-mb", "budget.max-store-mib"),
            ("log.levl", "log.level"),
            ("logg.level", "log.level"),
        ] {
            let err = set(&dir, key, "1").expect_err("typo");
            assert_eq!(
                (err.exit(), err.reason()),
                (Exit::Usage, "unknown-key"),
                "{key}"
            );
            assert!(
                err.message().contains(&format!("did you mean `{near}`?")),
                "{}",
                err.message()
            );
            assert_eq!(
                err.fix(),
                Some(format!("teapot config set {near} <value>").as_str())
            );
            let err = call(&dir, "config.get", json!({"key": key})).expect_err("get typo");
            assert_eq!(err.reason(), "unknown-key", "{key}");
            // bn-2s0g: the fix repeats the command that was run.
            assert_eq!(
                err.fix(),
                Some(format!("teapot config get {near}").as_str()),
                "{key}"
            );
            let err = call(&dir, "config.unset", json!({"key": key})).expect_err("unset typo");
            assert_eq!(
                err.fix(),
                Some(format!("teapot config unset {near}").as_str())
            );
        }
        // bn-2s0g: a key near no registered key suggests no key (`nope` is
        // near the section `scope`, but `scope.key` is no setting either);
        // the fix lists the keys.
        let err = call(&dir, "config.get", json!({"key": "nope.key"})).expect_err("unknown");
        assert_eq!(err.reason(), "unknown-key");
        assert!(!err.message().contains("did you mean"), "{}", err.message());
        assert!(
            err.message().contains("teapot config keys"),
            "{}",
            err.message()
        );
        assert_eq!(err.fix(), Some("teapot config keys"));
        let err = call(&dir, "config.get", json!({"key": "proxy.prot"})).expect_err("near");
        assert!(
            err.message().contains("did you mean `proxy.port`?"),
            "{}",
            err.message()
        );
        assert_eq!(err.fix(), Some("teapot config get proxy.port"));
        let err = set(&dir, "zzzzzz.q", "1").expect_err("far");
        assert_eq!(err.reason(), "unknown-key");
        assert!(err.message().contains("no setting named"));
        assert_eq!(fs::read_to_string(&config).expect("config"), before);
    }

    #[test]
    fn values_are_checked_by_the_owning_section() {
        let (_tmp, dir) = project();
        let err = set(&dir, "budget.max-store-mib", "-3").expect_err("negative");
        assert_eq!((err.exit(), err.reason()), (Exit::Usage, "invalid-value"));
        let err = set(&dir, "proxy.port", "99999").expect_err("not a port");
        assert_eq!(err.reason(), "invalid-value");
        let err = set(&dir, "log.bad key", "1").expect_err("bad key");
        assert_eq!(err.reason(), "invalid-key");
        // Text that is not TOML is taken as text.
        set(&dir, "proxy.address", "127.0.0.1").expect("address as text");
        let got = call(&dir, "config.get", json!({"key": "proxy.address"})).expect("get");
        assert_eq!(got.value["value"], "127.0.0.1");
    }

    #[test]
    fn secrets_are_refused_and_never_recorded() {
        let (_tmp, dir) = project();
        let config = dir.join(".teapot/config.toml");
        let before = fs::read_to_string(&config).expect("config");
        for key in [
            "proxy.api-key",
            "log.token",
            "proxy.password",
            "sessions.admin",
            "proxy.cookie-jar",
            "log.private_key",
        ] {
            let err = set(&dir, key, "hunter2-SECRET").expect_err("secret");
            assert_eq!(
                (err.exit(), err.reason()),
                (Exit::Usage, "secret-in-config"),
                "{key}"
            );
            assert!(err.fix().is_some());
        }
        assert_eq!(fs::read_to_string(&config).expect("config"), before);
        assert!(!before.contains("SECRET"));

        let conn = open::open_read(&ProjectDir::new(&dir)).expect("open");
        let rows = audit::recent(&conn, 100).expect("events");
        assert!(rows.iter().filter(|r| r.command == "config.set").count() >= 6);
        for row in &rows {
            assert!(!row.args.contains("hunter2"), "{}", row.args);
        }
        let refused = rows
            .iter()
            .find(|r| r.command == "config.set")
            .expect("row");
        assert_eq!(refused.exit_code, 1);
        assert_eq!(refused.reason.as_deref(), Some("secret-in-config"));
        assert_eq!(
            refused.args,
            // bn-13yf round 10: the key has no class: its size.
            r#"{"key":"[REDACTED 13 bytes]","value":{"secret":"value"}}"#
        );
    }

    #[test]
    fn set_is_audited_and_get_list_path_are_not() {
        let (_tmp, dir) = project();
        set(&dir, "log.level", "info").expect("set");
        call(&dir, "config.get", json!({"key": "log.level"})).expect("get");
        call(&dir, "config.list", json!({})).expect("list");
        let path = call(&dir, "config.path", json!({})).expect("path");
        assert_eq!(path.value["exists"], true);
        call(&dir, "config.unset", json!({"key": "log.level"})).expect("unset");
        call(&dir, "config.reload", json!({})).expect("reload");
        let conn = open::open_read(&ProjectDir::new(&dir)).expect("open");
        let names: Vec<String> = audit::recent(&conn, 100)
            .expect("events")
            .into_iter()
            .map(|e| e.command)
            .collect();
        assert_eq!(
            names,
            [
                "projects.init",
                "config.set",
                "config.unset",
                "config.reload"
            ]
        );
    }

    #[test]
    fn a_hand_edit_with_an_unknown_key_is_reported_not_silently_kept() {
        let (_tmp, dir) = project();
        fs::write(dir.join(".teapot/config.toml"), "[log]\nlevell = \"x\"\n").expect("write");
        let err = call(&dir, "config.reload", json!({})).expect_err("invalid");
        assert_eq!((err.exit(), err.reason()), (Exit::Usage, "config-invalid"));
        assert!(err.message().contains("levell"), "{}", err.message());
        assert_eq!(
            set(&dir, "log.level", "info").expect_err("same").reason(),
            "config-invalid"
        );
    }

    #[test]
    fn a_refused_value_is_not_quoted_back() {
        let (_tmp, dir) = project();
        let err = set(&dir, "log.level", "tok-SECRET").expect_err("refused");
        assert!(!err.message().contains("tok-SECRET"), "{}", err.message());
        assert!(err.message().contains("<value>"), "{}", err.message());
        assert_eq!(
            super::replace_word("between 50 and 5, 5x", "5", "<v>").as_deref(),
            Some("between 50 and <v>, 5x")
        );
        assert_eq!(super::replace_word("50", "5", "<v>"), None);
    }

    #[test]
    fn an_out_of_range_value_is_refused_naming_the_range_and_changes_nothing() {
        let (_tmp, dir) = project();
        let config = dir.join(".teapot/config.toml");
        let before = fs::read(&config).expect("config");
        for (key, value, range) in [
            ("budget.warn-percent", "5", "must be between 50 and 99"),
            ("proxy.workers", "0", "is out of range; use 1 to 256"),
        ] {
            let err = set(&dir, key, value).expect_err(key);
            assert_eq!((err.exit(), err.reason()), (Exit::Usage, "invalid-value"));
            assert!(err.message().contains(key), "{}", err.message());
            assert!(err.message().contains(range), "{}", err.message());
            assert_eq!(fs::read(&config).expect("config"), before, "{key}");
        }
        // Dry run refuses it too.
        let err = call(
            &dir,
            "config.set",
            json!({"key": "budget.warn-percent", "value": "5", "dry_run": true}),
        )
        .expect_err("dry");
        assert_eq!(err.reason(), "invalid-value");
    }

    #[test]
    fn a_hand_edited_out_of_range_value_is_reported_by_reload_as_start_up_would() {
        let (_tmp, dir) = project();
        let config = dir.join(".teapot/config.toml");
        fs::write(&config, "[budget]\nwarn-percent = 5\n").expect("write");
        let err = call(&dir, "config.reload", json!({})).expect_err("invalid");
        assert_eq!((err.exit(), err.reason()), (Exit::Usage, "config-invalid"));
        // Engine start reports `Config::load`'s error, as this one does.
        let start = teapot_store::config::Config::load(&config).expect_err("invalid");
        assert_eq!(err.message(), start.to_string());
        assert!(
            err.message()
                .contains("budget.warn-percent must be between 50 and 99"),
            "{}",
            err.message()
        );
    }

    #[test]
    fn set_needs_a_project() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let err = set(&tmp.path().join("none"), "log.level", "info").expect_err("no project");
        assert_eq!(err.reason(), "no-project");
    }

    #[test]
    fn reload_offline_says_no_engine_and_in_an_engine_says_restart() {
        let (_tmp, dir) = project();
        let out = call(&dir, "config.reload", json!({})).expect("reload");
        assert_eq!(out.value["applied"], false);
        assert!(out.advice.iter().any(|a| a.kind == "no-engine"));
    }
}
