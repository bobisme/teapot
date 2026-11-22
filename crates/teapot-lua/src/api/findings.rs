//! `t.findings.list(filter, opts)` and `t.findings.get(id, opts)` (plan 8.2,
//! m5-plan-fixes fix 16).
//!
//! Read only. Check state: each yields [`OpRequest::Findings`]; the hook
//! state raises `not-in-hook` as `t.flows` does (a store read can take long
//! and a hook may not wait). Passive checks and lead rules run in the check
//! state and may read (nothing here sends or changes anything); there is no
//! dismiss, record or write from Lua.
//!
//! # What a script gets back
//!
//! Exactly what the store holds, and no more: the recorder redacts a
//! finding's detail and its evidence notes before it writes them (layout
//! rule 8), so a string here never holds a credential value, and this API
//! adds no request or response value of its own. A flow behind a finding is
//! named by number (`evidence[i].flow`); a script that wants the flow reads
//! it with `t.flows.get`, which is the flow API's own decision.
//!
//! `values = true` is accepted and sent to the engine with the script's
//! name (so a later reader of the audit log can see who asked), but today
//! it returns the same strings: the store holds no unredacted value to give.
//! If the recorder ever keeps one, the engine arm
//! (`engine/lua/ops/findings.rs`) is the one place that decides.
//!
//! # `t.findings.list(filter?, {limit?, after?, values?})`
//!
//! `filter` is text, `nil` or `""` for every finding. Terms are separated by
//! spaces; each is `key:value` (several values separated by `,` match any of
//! them); terms are anded:
//!
//! | key | value |
//! |---|---|
//! | `severity` | `info`, `low`, `medium`, `high`, `critical`; `>=medium` means that or worse |
//! | `state` | `open`, `dismissed`, `fixed` |
//! | `check` | a check id (`xss.reflected`) |
//! | `host` | a host name |
//! | `job` | a job number that found it |
//! | `group` | a group key |
//!
//! Findings come oldest first (by number). `limit` is 1 to [`MAX_LIMIT`]
//! (default [`DEFAULT_LIMIT`]); `after` is the `next` of an earlier list. The
//! result is an array of finding tables with `cut` (more matched than were
//! returned) and `next` (the cursor, or nil). Each finding is
//! `{ id, fingerprint, check_id, group_key, severity, confidence, state,
//! dismissed_reason, title, description, remediation, detail, source,
//! endpoint = {scheme, host, port, method, template, shape_key}, point,
//! session, first_job, last_job, first_seen_at, last_seen_at, seen_count,
//! repro_flow, repro_state, verify_state, note, evidence = { {id, flow,
//! role, job, note, at}, ...} }` (the stored row, `teapot_store::findings::
//! FindingRow`; a field without a value is absent), with at most
//! [`LIST_EVIDENCE`] evidence rows each.
//!
//! # `t.findings.get(id, {values?})`
//!
//! One finding as above with all its evidence (at most 256 rows); a number
//! that is not a finding raises `{reason = "no-such-finding"}`.
//!
//! Owner: bn-3jf5 (M5, notes/m5-layout.md). The engine side is
//! `engine/lua/ops/findings.rs`.

use mlua::serde::SerializeOptions;
use mlua::{Lua, LuaSerdeExt, MultiValue, Table, Value};
use teapot_core::filter::error::nearest;
use teapot_core::findings::{FindingState, Severity};

use super::Role;
use crate::api::reference::{ApiEntry, Availability};
use crate::check::yielding;
use crate::error::{Reason, api_error, thrower};
use crate::ops::{OpRequest, OpValue};

/// Findings `t.findings.list` returns when `limit` is not given.
pub const DEFAULT_LIMIT: u32 = 100;
/// Most findings one `t.findings.list` call returns.
pub const MAX_LIMIT: u32 = 500;
/// Evidence rows per finding in a list.
pub const LIST_EVIDENCE: u32 = 8;
/// Evidence rows of one `t.findings.get`.
pub const GET_EVIDENCE: u32 = 256;

/// Most terms, and most values in one term, of a filter.
const MAX_TERMS: usize = 16;
/// The longest filter, in bytes.
const MAX_FILTER: usize = 1024;
/// The keys of a filter.
pub const FILTER_KEYS: &[&str] = &["severity", "state", "check", "host", "job", "group"];
/// The keys of the options table.
const OPTION_KEYS: &[&str] = &["limit", "after", "values"];

/// The reference rows of `t.findings.list` and `t.findings.get`
/// (`api/reference.rs`, slot bn-3jf5).
pub const REFERENCE: [ApiEntry; 2] = [
    ApiEntry {
        name: "t.findings.list",
        availability: Availability::CheckOnly,
        signature: "t.findings.list(filter, {limit = 100, after = cursor, values = false})",
        summary: "Read findings, oldest first, as an array of finding tables {id, check_id, group_key, severity, confidence, state, title, description, remediation, detail, source, endpoint, point, first_seen_at, last_seen_at, seen_count, evidence = {{flow, role, job, note, at}}} (the stored row; at most 8 evidence rows each; fields without a value are absent). filter is text: space-separated key:value terms, several values with commas, all anded: severity:high, severity:>=medium, state:open, check:xss.reflected, host:shop.example, job:12, group:KEY; nil or \"\" is every finding. limit is 1 to 500; list.cut says more matched, list.next continues it (after = list.next). Read only: no dismiss and no write. Strings are what the store holds, redacted when the recorder wrote them: no credential value, and no request or response value the store does not hold; values = true is accepted and audited but returns the same strings today. Check state only (a passive check, a lead rule, a command or a job); in a hook it raises not-in-hook.",
    },
    ApiEntry {
        name: "t.findings.get",
        availability: Availability::CheckOnly,
        signature: "t.findings.get(id, {values = false})",
        summary: "One finding as t.findings.list gives it, with all its evidence (at most 256 rows); raises {reason = \"no-such-finding\"} when there is none. Read only, the same redacted strings, check state only; in a hook it raises not-in-hook.",
    },
];

// ---- The request ------------------------------------------------------------------

/// A `t.findings` operation for the engine (`OpRequest::Findings`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FindingsOp {
    /// `t.findings.list`.
    List {
        /// What to select.
        filter: Box<FindingsFilter>,
        /// At most this many (1 to [`MAX_LIMIT`]).
        limit: u32,
        /// Findings with an id above this (a `next` an earlier list gave).
        after: Option<i64>,
        /// `values = true` (see the module doc).
        values: bool,
        /// The calling script ([`crate::check::current_script`]).
        script: Option<String>,
    },
    /// `t.findings.get`.
    Get {
        /// The finding's number.
        id: i64,
        /// `values = true` (see the module doc).
        values: bool,
        /// The calling script.
        script: Option<String>,
    },
}

/// A parsed list filter. Every field empty or `None` selects everything.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FindingsFilter {
    /// Only these severities.
    pub severities: Vec<Severity>,
    /// Only this severity or worse (`severity:>=medium`).
    pub min_severity: Option<Severity>,
    /// Only these check ids.
    pub checks: Vec<String>,
    /// Only these states.
    pub states: Vec<FindingState>,
    /// Only this host.
    pub host: Option<String>,
    /// Only findings this job found.
    pub job: Option<u64>,
    /// Only this group.
    pub group: Option<String>,
}

impl FindingsFilter {
    /// Parses filter text (module doc); `""` selects everything.
    ///
    /// # Errors
    ///
    /// A message that names the term and, for an unknown key, the nearest
    /// key.
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() > MAX_FILTER {
            return Err(format!("the filter is over {MAX_FILTER} bytes"));
        }
        let mut out = Self::default();
        let mut seen: Vec<&str> = Vec::new();
        for (n, term) in text.split_whitespace().enumerate() {
            if n >= MAX_TERMS {
                return Err(format!("the filter has more than {MAX_TERMS} terms"));
            }
            let shown = || {
                term.chars()
                    .take(64)
                    .collect::<String>()
                    .escape_default()
                    .to_string()
            };
            let Some((key, value)) = term.split_once(':') else {
                return Err(format!(
                    "`{}` is not a term: terms are key:value, such as severity:high (keys: {})",
                    shown(),
                    FILTER_KEYS.join(", ")
                ));
            };
            if !FILTER_KEYS.contains(&key) {
                let hint = nearest(key, FILTER_KEYS.iter().copied())
                    .map_or_else(String::new, |k| format!(" Did you mean `{k}`?"));
                return Err(format!(
                    "unknown filter key `{}`.{hint} Keys are: {}",
                    key.chars().take(32).collect::<String>().escape_default(),
                    FILTER_KEYS.join(", ")
                ));
            }
            if seen.contains(&key) {
                return Err(format!(
                    "`{key}` is given twice: list several values with commas"
                ));
            }
            seen.push(key);
            if value.is_empty() {
                return Err(format!("`{key}:` needs a value"));
            }
            let values: Vec<&str> = value.split(',').collect();
            if values.len() > MAX_TERMS {
                return Err(format!("`{key}` has more than {MAX_TERMS} values"));
            }
            out.add(key, &values, &shown())?;
        }
        Ok(out)
    }

    fn add(&mut self, key: &str, values: &[&str], term: &str) -> Result<(), String> {
        let one = || -> Result<&str, String> {
            match values {
                [v] if !v.is_empty() => Ok(v),
                _ => Err(format!("`{key}` takes one value, in `{term}`")),
            }
        };
        match key {
            "severity" => {
                if let [v] = values
                    && let Some(rest) = v.strip_prefix(">=")
                {
                    self.min_severity =
                        Some(rest.parse().map_err(|e| format!("in `{term}`: {e}"))?);
                } else {
                    for v in values {
                        self.severities
                            .push(v.parse().map_err(|e| format!("in `{term}`: {e}"))?);
                    }
                }
            }
            "state" => {
                for v in values {
                    self.states
                        .push(v.parse().map_err(|e| format!("in `{term}`: {e}"))?);
                }
            }
            "check" => {
                for v in values {
                    if v.is_empty() || v.len() > 64 {
                        return Err(format!("a check id is 1 to 64 bytes, in `{term}`"));
                    }
                    self.checks.push((*v).to_owned());
                }
            }
            "host" => self.host = Some(one()?.to_ascii_lowercase()),
            "group" => self.group = Some(one()?.to_owned()),
            _ => {
                self.job = Some(
                    one()?
                        .parse()
                        .map_err(|_| format!("`job` is a job number, in `{term}`"))?,
                );
            }
        }
        Ok(())
    }
}

// ---- Install ----------------------------------------------------------------------

/// Installs `t.findings` for one state.
///
/// # Errors
///
/// A Lua error while making the functions (out of memory).
pub fn install(lua: &Lua, t: &Table, role: Role) -> mlua::Result<()> {
    let findings = lua.create_table()?;
    if role == Role::Hook {
        for name in ["list", "get"] {
            let error = api_error(Reason::NotInHook, &format!("t.findings.{name}"));
            findings.set(name, thrower(lua, error)?)?;
        }
    } else {
        findings.set(
            "list",
            yielding(lua, "t.findings.list", list_request, list_value)?,
        )?;
        findings.set(
            "get",
            yielding(
                lua,
                "t.findings.get",
                get_request,
                |lua, value| match value {
                    OpValue::Json(json) => to_lua(lua, &json),
                    _ => Err(unexpected("t.findings.get")),
                },
            )?,
        )?;
    }
    t.set("findings", findings)
}

fn unexpected(api: &str) -> mlua::Error {
    mlua::Error::runtime(format!("{api}: the engine answered with something else"))
}

/// JSON to Lua with `null` left out (a field with no value is absent).
fn to_lua(lua: &Lua, json: &serde_json::Value) -> mlua::Result<Value> {
    lua.to_value_with(
        json,
        SerializeOptions::new()
            .serialize_none_to_null(false)
            .serialize_unit_to_null(false),
    )
}

/// The options table of either call: `limit` and `after` for a list, `values`.
struct Options {
    limit: u32,
    after: Option<i64>,
    values: bool,
}

fn options(api: &str, value: Option<Value>, list: bool) -> mlua::Result<Options> {
    let mut out = Options {
        limit: DEFAULT_LIMIT,
        after: None,
        values: false,
    };
    let table = match value {
        None | Some(Value::Nil) => return Ok(out),
        Some(Value::Table(t)) => t,
        Some(other) => {
            return Err(mlua::Error::runtime(format!(
                "{api}: the options are a table like {{values = true}}, got {}",
                other.type_name()
            )));
        }
    };
    for pair in table.pairs::<Value, Value>() {
        let (key, value) = pair?;
        let Value::String(key) = key else {
            return Err(mlua::Error::runtime(format!(
                "{api}: option names are words, got {}",
                key.type_name()
            )));
        };
        let key = key.to_string_lossy();
        let allowed = OPTION_KEYS
            .iter()
            .copied()
            .filter(|k| list || *k == "values")
            .collect::<Vec<_>>();
        match (key.as_str(), value) {
            ("limit", Value::Integer(n)) if list => {
                out.limit = u32::try_from(n)
                    .ok()
                    .filter(|n| (1..=MAX_LIMIT).contains(n))
                    .ok_or_else(|| {
                        mlua::Error::runtime(format!(
                            "{api}: limit must be 1 to {MAX_LIMIT}, got {n}"
                        ))
                    })?;
            }
            ("after", Value::String(s)) if list => {
                out.after = Some(
                    s.to_str()?
                        .parse::<i64>()
                        .ok()
                        .filter(|n| *n >= 0)
                        .ok_or_else(|| {
                            mlua::Error::runtime(format!(
                                "{api}: after is the `next` of an earlier list"
                            ))
                        })?,
                );
            }
            ("after", Value::Integer(n)) if list && n >= 0 => out.after = Some(n),
            ("values", Value::Boolean(b)) => out.values = b,
            ("limit" | "after" | "values", _) if allowed.contains(&key.as_str()) => {
                return Err(mlua::Error::runtime(format!(
                    "{api}: the wrong type for option `{key}`"
                )));
            }
            _ => {
                let hint = nearest(&key, allowed.iter().copied())
                    .map_or_else(String::new, |k| format!(" Did you mean `{k}`?"));
                return Err(mlua::Error::runtime(format!(
                    "{api}: unknown option `{}`.{hint} Options are: {}",
                    key.chars().take(32).collect::<String>().escape_default(),
                    allowed.join(", ")
                )));
            }
        }
    }
    Ok(out)
}

fn list_request(lua: &Lua, args: MultiValue) -> mlua::Result<OpRequest> {
    const API: &str = "t.findings.list";
    let mut args = args.into_iter();
    let filter = match args.next() {
        None | Some(Value::Nil) => FindingsFilter::default(),
        Some(Value::String(s)) => {
            let text = s.to_str().map_err(|_| {
                mlua::Error::runtime(format!("{API}: the filter is not valid UTF-8"))
            })?;
            FindingsFilter::parse(&text).map_err(|e| mlua::Error::runtime(format!("{API}: {e}")))?
        }
        Some(other) => {
            return Err(mlua::Error::runtime(format!(
                "{API}: the filter is a string such as \"severity:high\" (or nil for every finding), got {}",
                other.type_name()
            )));
        }
    };
    let Options {
        limit,
        after,
        values,
    } = options(API, args.next(), true)?;
    Ok(OpRequest::Findings(FindingsOp::List {
        filter: Box::new(filter),
        limit,
        after,
        values,
        script: crate::check::current_script(lua),
    }))
}

fn get_request(lua: &Lua, args: MultiValue) -> mlua::Result<OpRequest> {
    const API: &str = "t.findings.get";
    let mut args = args.into_iter();
    let id = match args.next() {
        Some(Value::Integer(n)) => Some(n),
        Some(Value::String(s)) => s.to_str().ok().and_then(|s| s.parse::<i64>().ok()),
        _ => None,
    }
    .filter(|n| *n >= 1)
    .ok_or_else(|| {
        mlua::Error::runtime(format!(
            "{API}: the id is a finding number, such as 7 (from finding.id)"
        ))
    })?;
    let Options { values, .. } = options(API, args.next(), false)?;
    Ok(OpRequest::Findings(FindingsOp::Get {
        id,
        values,
        script: crate::check::current_script(lua),
    }))
}

/// A list's answer: `{ findings = [...], cut, next }` as JSON, to the array
/// with `cut` and `next`.
fn list_value(lua: &Lua, value: OpValue) -> mlua::Result<Value> {
    let OpValue::Json(json) = value else {
        return Err(unexpected("t.findings.list"));
    };
    let Some(rows) = json.get("findings") else {
        return Err(unexpected("t.findings.list"));
    };
    let Value::Table(list) = to_lua(lua, rows)? else {
        return Err(unexpected("t.findings.list"));
    };
    list.set(
        "cut",
        json.get("cut")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
    )?;
    list.set(
        "next",
        json.get("next")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
    )?;
    Ok(Value::Table(list))
}

#[cfg(test)]
mod tests;
