//! Step 4 of the algorithm (module doc): choose a source for each
//! occurrence and write its rule and substitution.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::gather::{Cand, Found, Occ, RANK_REGEX, Source};
use super::value::{self, Strength};
use super::{Alternative, Explained, MAX_ALTERNATIVES, Stats, StepRules, Unexplained, Why};
use crate::edit::Location as EditLocation;
use crate::macros::template::{MAX_NAME_BYTES, RESERVED, check_var};
use crate::macros::{
    Extract, ExtractFrom, MAX_EXTRACTS, MAX_SUBSTITUTES, MAX_URL_BYTES, Sub, SubAt, Template,
    escape,
};
use crate::session::Secret;
use crate::shape::Location;

/// Sources tried for one occurrence before giving up.
const MAX_TRIES: usize = 8;

/// The result of step 4.
pub type Resolved = (
    Vec<StepRules>,
    Vec<Explained>,
    Vec<Unexplained>,
    Vec<Unexplained>,
);

/// Why an occurrence got no rule.
enum Miss {
    /// Reported in [`super::Correlation::unexplained`].
    Report(Why),
    /// A later send of a value that is not the server's (bn-373o):
    /// reported in [`super::Correlation::resent`].
    Resent(Why),
}

struct Out {
    steps: Vec<StepRules>,
    explained: Vec<Explained>,
    unexplained: Vec<Unexplained>,
    resent: Vec<Unexplained>,
    /// `(step, from, expr)` of each rule written, to its index and variable.
    rules: HashMap<(usize, ExtractFrom, String), (usize, String)>,
    used_names: BTreeSet<String>,
    /// Per step, the path pieces `(start, end, variable, explained index)`.
    path_pieces: BTreeMap<usize, Vec<(usize, usize, String, usize)>>,
}

/// Chooses a source for each occurrence, in request order.
pub fn resolve(found: &Found, paths: &[&[u8]], stats: &mut Stats) -> Resolved {
    let mut out = Out {
        steps: vec![StepRules::default(); paths.len()],
        explained: Vec::new(),
        unexplained: Vec::new(),
        resent: Vec::new(),
        rules: HashMap::new(),
        used_names: BTreeSet::new(),
        path_pieces: BTreeMap::new(),
    };
    for occ in &found.occs {
        let cand = &found.cands[occ.cand];
        let (why, resent) = match explain(&mut out, occ, cand, paths) {
            Ok(()) => continue,
            Err(Miss::Report(why)) => (why, false),
            Err(Miss::Resent(why)) => (why, true),
        };
        // A header only correlation reads (`headers.rs`) that no
        // response held is the client's own (a constant, a client id):
        // not the server's, so not reported.
        if occ.wide && why == Why::NotFound {
            continue;
        }
        if why == Why::Limit {
            stats.limited = true;
        }
        let entry = unexplained(occ, cand, why);
        if resent {
            out.resent.push(entry);
        } else {
            out.unexplained.push(entry);
        }
    }
    write_paths(&mut out, paths);
    (out.steps, out.explained, out.unexplained, out.resent)
}

fn unexplained(occ: &Occ, cand: &Cand, why: Why) -> Unexplained {
    Unexplained {
        step: occ.step,
        location: occ.location,
        name: occ.name.clone(),
        occurrence: occ.occurrence,
        value: Secret::new(cand.value.clone()),
        credential_name: value::is_credential_name(&occ.name),
        why,
    }
}

/// What earlier responses showed of a value no rule reads: the latest
/// unreadable place, else the latest encoded one, else nothing.
fn evidence(cand: &Cand, before: usize) -> Why {
    if let Some(&step) = cand.unreadable.iter().filter(|&&s| s < before).max() {
        return Why::NoRule { step };
    }
    cand.encoded
        .iter()
        .filter(|(s, _)| *s < before)
        .max_by_key(|(s, _)| *s)
        .map_or(Why::NotFound, |&(step, encoding)| Why::Encoded {
            step,
            encoding,
        })
}

/// How well a source's name matches a parameter's: 3 the same name, 2
/// equal when normalized (`csrf_token`, `csrf-token`), 1 one ends with the
/// other (`x-csrf-token` and `csrf_token`), 0 neither.
fn affinity(param: &str, source: &str) -> u8 {
    let (p, s) = (value::normalize(param), value::normalize(source));
    if p.is_empty() || s.is_empty() {
        0
    } else if param.eq_ignore_ascii_case(source) {
        3
    } else if p == s {
        2
    } else {
        u8::from(p.ends_with(&s) || s.ends_with(&p))
    }
}

/// `why` reported at the first request that sends the value, else as a
/// resend.
const fn miss(occ: &Occ, cand: &Cand, why: Why) -> Miss {
    if occ.step == cand.first_request {
        Miss::Report(why)
    } else {
        Miss::Resent(why)
    }
}

/// `Err(Miss::Resent(_))`: a later send of a value that is not the
/// server's, which a caller that keeps only some steps must judge too
/// (bn-373o).
fn explain(out: &mut Out, occ: &Occ, cand: &Cand, paths: &[&[u8]]) -> Result<(), Miss> {
    if cand.strength == Strength::Weak {
        return Err(miss(occ, cand, Why::NotFound));
    }
    // The server's value: some response before its first request holds it.
    let servers = cand.sources.iter().any(|s| s.step < cand.first_request);
    if !servers {
        return Err(miss(occ, cand, evidence(cand, occ.step)));
    }
    let mut usable: Vec<(usize, &Source)> = cand
        .sources
        .iter()
        .enumerate()
        .filter(|(_, s)| s.step < occ.step)
        .collect();
    usable.sort_by_key(|(i, s)| {
        (
            s.rank == RANK_REGEX,
            Reverse(s.step),
            Reverse(affinity(&occ.name, &s.name)),
            s.rank,
            *i,
        )
    });
    let at = sub_at(occ, paths).ok_or(Miss::Report(Why::NoSubstitution))?;
    // The literal around the variable must make a template (it always
    // does once escaped; checked before any rule is written).
    Template::parse(&format!("{}{{{{v}}}}", escape(&occ.prefix)))
        .map_err(|_| Miss::Report(Why::NoSubstitution))?;
    let mut limit = false;
    for &(_, source) in usable.iter().take(MAX_TRIES) {
        let key = (source.step, source.rule.from, source.rule.expr.clone());
        let existing = out.rules.get(&key).cloned();
        if existing.is_none() && out.steps[source.step].extract.len() >= MAX_EXTRACTS {
            limit = true;
            continue;
        }
        if !has_slot(out, occ.step, &at) {
            return Err(Miss::Report(Why::Limit));
        }
        let (rule, variable) = existing.unwrap_or_else(|| {
            let base = if source.name.is_empty() {
                &occ.name
            } else {
                &source.name
            };
            let variable = var_name(base, &mut out.used_names);
            let steps = &mut out.steps[source.step].extract;
            steps.push(Extract {
                name: variable.clone(),
                from: source.rule.from,
                expr: source.rule.expr.clone(),
            });
            let index = steps.len() - 1;
            out.rules.insert(key, (index, variable.clone()));
            (index, variable)
        });
        let substitute = match &at {
            At::Sub(at) => {
                let value = Template::parse(&format!("{}{{{{{variable}}}}}", escape(&occ.prefix)))
                    .map_err(|_| Miss::Report(Why::NoSubstitution))?;
                let subs = &mut out.steps[occ.step].substitute;
                subs.push(Sub {
                    at: at.clone(),
                    value,
                });
                subs.len() - 1
            }
            At::Path(start, end) => {
                out.path_pieces.entry(occ.step).or_default().push((
                    *start,
                    *end,
                    variable.clone(),
                    out.explained.len(),
                ));
                0
            }
        };
        out.explained.push(Explained {
            step: occ.step,
            location: occ.location,
            name: occ.name.clone(),
            occurrence: occ.occurrence,
            len: cand.value.len(),
            value: Secret::new(cand.value.clone()),
            source_step: source.step,
            from: source.rule.from,
            rule,
            substitute,
            variable,
            cookie_jar: source.rule.from == ExtractFrom::SetCookie
                && occ.location == Location::Cookie
                && source.name == occ.name,
            alternatives: alternatives(&usable, source),
        });
        return Ok(());
    }
    if limit {
        return Err(Miss::Report(Why::Limit));
    }
    let latest = usable.iter().map(|(_, s)| s.step).max().unwrap_or_default();
    Err(Miss::Report(Why::NoRule { step: latest }))
}

/// Whether step `step` can take one more substitution at `at`; one slot is
/// kept for the step's `path:` substitution, written last.
fn has_slot(out: &Out, step: usize, at: &At) -> bool {
    let path_slot = usize::from(out.path_pieces.contains_key(&step));
    let new_slot = match at {
        At::Path(..) => usize::from(path_slot == 0),
        At::Sub(_) => 1,
    };
    out.steps[step].substitute.len() + path_slot + new_slot <= MAX_SUBSTITUTES
}

/// The other sources, latest first, one per step and kind.
fn alternatives(usable: &[(usize, &Source)], chosen: &Source) -> Vec<Alternative> {
    let mut out: Vec<Alternative> = Vec::new();
    for (_, s) in usable {
        if std::ptr::eq(*s, chosen) {
            continue;
        }
        let alt = Alternative {
            step: s.step,
            from: s.rule.from,
        };
        if !out.contains(&alt) && (alt.step != chosen.step || alt.from != chosen.rule.from) {
            out.push(alt);
        }
    }
    out.sort_by_key(|a| Reverse(a.step));
    out.truncate(MAX_ALTERNATIVES);
    out
}

/// Where a substitution writes.
enum At {
    Sub(SubAt),
    /// A path segment: its byte range in the raw path.
    Path(usize, usize),
}

fn sub_at(occ: &Occ, paths: &[&[u8]]) -> Option<At> {
    // bn-3pn5: one shared rule for a field of a name that may repeat:
    // `form#<n>:` for a form or query name sent more than once, none for a
    // repeated cookie or header (its edit would drop the others).
    let field = |location| SubAt::field(location, &occ.name, occ.occurrence, occ.count);
    let text = match occ.location {
        Location::Query => return field(EditLocation::Query).map(At::Sub),
        Location::Form => return field(EditLocation::Form).map(At::Sub),
        Location::Cookie => return field(EditLocation::Cookie).map(At::Sub),
        Location::Header => return field(EditLocation::Header).map(At::Sub),
        // A JSON path names one value; a repeated key is not written.
        Location::Json if occ.occurrence == 0 && occ.count == 1 => {
            format!("json:{}", occ.json_path.as_ref()?)
        }
        Location::Path => {
            let (start, end) = occ.path_range?;
            let path = paths.get(occ.step)?;
            // Within the macro's URL bound, so the path template always
            // parses (at most 32 references, escaped literals).
            if path.len() > MAX_URL_BYTES {
                return None;
            }
            std::str::from_utf8(path).ok()?;
            return Some(At::Path(start, end));
        }
        _ => return None,
    };
    SubAt::parse(&text).ok().map(At::Sub)
}

/// One `path:` substitution per step, the raw path with each explained
/// segment replaced by its variable.
fn write_paths(out: &mut Out, paths: &[&[u8]]) {
    let pieces = std::mem::take(&mut out.path_pieces);
    for (step, mut pieces) in pieces {
        pieces.sort_by_key(|p| p.0);
        let Some(Ok(path)) = paths.get(step).map(|p| std::str::from_utf8(p)) else {
            continue;
        };
        let mut text = String::new();
        let mut at = 0;
        for (start, end, variable, _) in &pieces {
            let Some(literal) = path.get(at..*start) else {
                continue;
            };
            text.push_str(&escape(literal));
            text.push_str("{{");
            text.push_str(variable);
            text.push_str("}}");
            at = *end;
        }
        text.push_str(&escape(path.get(at..).unwrap_or_default()));
        let (Ok(value), Ok(at)) = (Template::parse(&text), SubAt::parse("path:")) else {
            continue;
        };
        let subs = &mut out.steps[step].substitute;
        subs.push(Sub { at, value });
        let index = subs.len() - 1;
        for (_, _, _, explained) in pieces {
            out.explained[explained].substitute = index;
        }
    }
}

/// A variable name from a source's name: letters, digits, `_` and `-`
/// (anything else becomes `_`), starting with a letter or `_`, not
/// reserved, unique (`_2`, `_3`, ...).
fn var_name(base: &str, used: &mut BTreeSet<String>) -> String {
    let mut name: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(MAX_NAME_BYTES - 8)
        .collect();
    if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        name.insert(0, 'v');
        name.insert(1, '_');
        name.truncate(MAX_NAME_BYTES - 8);
    }
    if RESERVED.contains(&name.as_str()) {
        name.push_str("_v");
    }
    if check_var(&name).is_err() {
        "value".clone_into(&mut name);
    }
    let mut unique = name.clone();
    let mut n = 2;
    while used.contains(&unique) {
        unique = format!("{name}_{n}");
        n += 1;
    }
    used.insert(unique.clone());
    unique
}
