//! bn-13yf round 12: every sensitive name, in every key form, with every
//! separator and spacing, has its value withheld by the recorder and by the
//! command line's error (the TUI's path), generated from the one name list
//! (TESTMARKER-13yf-name-matrix).
//!
//! The names are every one of [`sensitive_exact_names`], each also as
//! `x-<name>` and `<name>_token`, and every part of
//! [`sensitive_name_parts`] alone. Each is written with `=` and `:`, with
//! no space, one, two or a tab after the separator, one or a tab before
//! it, or one on each side; its key bare, in `"` or
//! in `'`; its value in every form of [`value_forms`] (bare, quoted, and
//! quoted with escaped quotes, backslash runs and no close).

use teapot_api::registry::argv::{LineError, LineErrorKind};
use teapot_api::registry::message_for_record;
use teapot_core::redact::{Redactor, scan, sensitive_exact_names, sensitive_name_parts};

/// The opaque value: no secret format, so only the name can withhold it.
const OPAQUE: &str = "OPAQUE13YF";

/// Every value form (bn-13yf round 13): bare, quoted, and quoted values
/// whose end a scanner can get wrong, with the secret where a wrong end
/// leaks it: after an escaped quote (an odd run of 1, 3 or 5 backslashes
/// before it), before a real end quote that follows an even run (2, 4, 6),
/// after `\'` in a single-quoted value, and in a value that never closes.
fn value_forms() -> Vec<String> {
    let mut out = vec![OPAQUE.to_owned(), format!("\"{OPAQUE}\"")];
    for n in 1..=6 {
        let run = "\\".repeat(n);
        out.push(if n % 2 == 1 {
            format!("\"pre{run}\"{OPAQUE}\"")
        } else {
            format!("\"{OPAQUE}{run}\"")
        });
    }
    out.push(format!("'pre\\'{OPAQUE}'"));
    out.push(format!("\"pre\\\"{OPAQUE}"));
    out.push(format!("\"{OPAQUE}"));
    out
}

/// Every case: `(name, typed text)`.
fn cases() -> Vec<(String, String)> {
    let mut names: Vec<String> = Vec::new();
    for name in sensitive_exact_names() {
        names.push((*name).to_owned());
        names.push(format!("x-{name}"));
        names.push(format!("{name}_token"));
    }
    names.extend(sensitive_name_parts().iter().map(|p| (*p).to_owned()));
    // (before the separator, after it).
    let spacings: [(&str, &str); 7] = [
        ("", ""),
        ("", " "),
        ("", "  "),
        ("", "\t"),
        (" ", ""),
        ("\t", ""),
        (" ", " "),
    ];
    let mut out = Vec::new();
    for name in &names {
        for sep in ['=', ':'] {
            for (before, after) in spacings {
                for key_quote in ["", "\"", "'"] {
                    for value in value_forms() {
                        out.push((
                            name.clone(),
                            format!("{key_quote}{name}{key_quote}{before}{sep}{after}{value}"),
                        ));
                    }
                }
            }
        }
    }
    out
}

/// The cases whose value `shown` leaves in its output.
fn leaks(shown: impl Fn(&str) -> String) -> Vec<String> {
    cases()
        .into_iter()
        .filter_map(|(_, typed)| {
            let out = shown(&typed);
            out.contains(OPAQUE)
                .then(|| format!("{typed:?} -> {out:?}"))
        })
        .collect()
}

fn assert_none(what: &str, leaked: &[String]) {
    assert!(
        leaked.is_empty(),
        "{what}: {} of {} cases leave the value:\n{}",
        leaked.len(),
        cases().len(),
        leaked.join("\n")
    );
}

#[test]
fn the_recorder_withholds_every_sensitive_value_in_every_form() {
    assert_none("bare", &leaks(message_for_record));
    assert_none(
        "in a message",
        &leaks(|t| message_for_record(&format!("unexpected word `{t}` here"))),
    );
}

/// The core's last resort (`scrub`, what every log and stored text goes
/// through): the same names and the same separator rule, no list of its own.
#[test]
fn the_core_fallback_withholds_every_sensitive_value_in_every_form() {
    let redactor = Redactor::standard();
    assert_none(
        "scrub",
        &leaks(|t| String::from_utf8_lossy(&redactor.scrub(t.as_bytes())).into_owned()),
    );
}

/// `Redactor::text` (what a redacted findings export and a HAR flow error
/// go through).
#[test]
fn redactor_text_withholds_every_sensitive_value_in_every_form() {
    let redactor = Redactor::standard();
    assert_none("text", &leaks(|t| redactor.text(t)));
}

/// The TUI's command line (and every front end's line parser): a quoted
/// extra word is an `Extra` error, recorded where it is made.
#[test]
fn a_line_error_withholds_every_sensitive_value_in_every_form() {
    assert_none(
        "line error",
        &leaks(|t| {
            let e = LineError::new(LineErrorKind::Extra(t.to_owned()), 0..t.len());
            format!("{e} {:?}", e.kind)
        }),
    );
}

#[test]
fn the_matrix_covers_every_name_of_the_list() {
    let cases = cases();
    for name in sensitive_exact_names().iter().chain(sensitive_name_parts()) {
        assert!(cases.iter().any(|(n, _)| n == name), "{name}");
    }
    // 30 names x 3 forms + the parts, x 2 x 7 x 3 x 11 value forms.
    assert!(cases.len() >= 40_000, "{}", cases.len());
}

// ---- Key encodings (bn-13yf round 14) ----------------------------------------------

/// Every key-encoding case: `(typed text, whether its value must be
/// withheld)`. Each sensitive name in every spelling of
/// [`scan::spellings`] (one character as `\uXXXX` at each position, upper
/// and lower hex, all escaped, `\/` inside, a surrogate pair, a non-ASCII
/// lookalike, and keys that hide their name), as a JSON key and as JSON
/// shown inside a quoted string, with `:` and `=`, with and without a
/// space, the value quoted and bare. The value must be withheld when the
/// key decodes to a sensitive name, imitates one (a lookalike letter, an
/// emoji inside: bn-13yf round 14) or hides its name (fail closed); the
/// non-ASCII names of [`scan::kept_spellings`] keep it (the widening is
/// bounded).
fn key_cases() -> Vec<(String, bool)> {
    let redactor = Redactor::standard();
    let mut out = Vec::new();
    let spellings = sensitive_exact_names()
        .iter()
        .chain(sensitive_name_parts())
        .flat_map(|name| scan::spellings(name))
        .chain(scan::kept_spellings());
    {
        for spelling in spellings {
            // A lookalike is withheld as the name it imitates; any other
            // spelling by the name it decodes to (the kept set: names whose
            // projection names no secret).
            let withheld = spelling.imitates
                || spelling
                    .decoded
                    .as_deref()
                    .is_none_or(|n| redactor.is_sensitive_name(n.as_bytes()));
            for sep in [':', '='] {
                for space in ["", " "] {
                    let written = &spelling.written;
                    out.push((
                        format!("{{\"{written}\"{sep}{space}\"{OPAQUE}\"}}"),
                        withheld,
                    ));
                    out.push((format!("{{\"{written}\"{sep}{space}{OPAQUE}}}"), withheld));
                    let escaped = spelling.escaped();
                    out.push((
                        format!("\"{{\\\"{escaped}\\\"{sep}{space}\\\"{OPAQUE}\\\"}}\""),
                        withheld,
                    ));
                }
            }
        }
    }
    out
}

/// The key cases `shown` gets wrong: a value left that must be withheld,
/// or one withheld that names no secret.
fn key_errors(shown: impl Fn(&str) -> String) -> (Vec<String>, Vec<String>) {
    let (mut leaked, mut widened) = (Vec::new(), Vec::new());
    for (typed, withheld) in key_cases() {
        let out = shown(&typed);
        match (withheld, out.contains(OPAQUE)) {
            (true, true) => leaked.push(format!("{typed} -> {out}")),
            (false, false) => widened.push(format!("{typed} -> {out}")),
            _ => {}
        }
    }
    (leaked, widened)
}

/// What a path shows for a typed text.
type Shown<'a> = &'a dyn Fn(&str) -> String;

/// TESTMARKER-13yf-key-encodings: every path reads a key decoded, by the
/// one tokenizer. Each path's counts are reported before the test fails.
#[test]
fn every_path_reads_every_key_spelling_decoded() {
    let redactor = Redactor::standard();
    let paths: [(&str, Shown<'_>); 4] = [
        ("message_for_record", &message_for_record),
        ("line error", &|t: &str| {
            let e = LineError::new(LineErrorKind::Extra(t.to_owned()), 0..t.len());
            format!("{e} {:?}", e.kind)
        }),
        ("scrub", &|t: &str| {
            String::from_utf8_lossy(&redactor.scrub(t.as_bytes())).into_owned()
        }),
        ("Redactor::text", &|t: &str| redactor.text(t)),
    ];
    let total = key_cases().len();
    let mut report = Vec::new();
    let mut detail = Vec::new();
    for (what, shown) in paths {
        let (leaked, widened) = key_errors(shown);
        if leaked.is_empty() && widened.is_empty() {
            continue;
        }
        report.push(format!(
            "{what}: {} of {total} leak, {} widen",
            leaked.len(),
            widened.len()
        ));
        detail.extend(leaked.into_iter().take(5));
        detail.extend(widened.into_iter().take(5));
    }
    assert!(
        report.is_empty(),
        "{}\n--\n{}",
        report.join("\n"),
        detail.join("\n")
    );
}

#[test]
fn the_key_matrix_has_both_outcomes() {
    let cases = key_cases();
    let kept = cases.iter().filter(|(_, w)| !w).count();
    // The kept set alone: 8 names x 2 spellings x 2 x 2 x 3 forms.
    assert!(kept >= 192, "{kept} kept cases");
    let redactor = Redactor::standard();
    for spelling in scan::kept_spellings() {
        let name = spelling.decoded.expect("a name");
        assert!(!redactor.is_sensitive_name(name.as_bytes()), "{name}");
    }
    assert!(cases.len() - kept >= 5_000, "{} cases", cases.len());
}

// ---- Wrapped keys (bn-13yf round 15) ---------------------------------------------

/// Every wrapped case: `(typed text, whether its value must be withheld)`.
/// Each sensitive name (and `Authorization`, `Proxy-Authorization`) wrapped
/// in every way of [`scan::wrapped`], with `=` and `:`, three spacings, and
/// every value form (and the value itself wrapped, and `Digest <value>`
/// after an authorization name); the words of [`scan::KEPT_WORDS`] wrapped
/// the same ways keep a plain value.
fn wrapped_cases() -> Vec<(String, bool)> {
    let mut values = value_forms();
    values.push(format!("`{OPAQUE}`"));
    values.push(format!("**{OPAQUE}**"));
    let mut out = Vec::new();
    let names = sensitive_exact_names()
        .iter()
        .chain(sensitive_name_parts())
        .chain(&["Authorization", "Proxy-Authorization"]);
    for name in names {
        let mut values = values.clone();
        if name.to_ascii_lowercase().ends_with("authorization") {
            values.push(format!("Digest {OPAQUE}"));
        }
        for key in scan::wrapped(name) {
            for sep in ['=', ':'] {
                for (before, after) in [("", ""), ("", " "), (" ", " ")] {
                    for value in &values {
                        out.push((format!("see {key}{before}{sep}{after}{value} ok"), true));
                    }
                }
            }
        }
    }
    for word in scan::KEPT_WORDS {
        for key in scan::wrapped(word) {
            for sep in ['=', ':'] {
                out.push((format!("see {key}{sep} {OPAQUE} ok"), false));
                out.push((format!("see {key}{sep}\"{OPAQUE}\" ok"), false));
            }
        }
    }
    out
}

/// TESTMARKER-13yf-wrapped-keys: every path reads a wrapped bare key.
#[test]
fn every_path_reads_every_wrapped_key() {
    let redactor = Redactor::standard();
    let paths: [(&str, Shown<'_>); 4] = [
        ("message_for_record", &message_for_record),
        ("line error", &|t: &str| {
            let e = LineError::new(LineErrorKind::Extra(t.to_owned()), 0..t.len());
            format!("{e} {:?}", e.kind)
        }),
        ("scrub", &|t: &str| {
            String::from_utf8_lossy(&redactor.scrub(t.as_bytes())).into_owned()
        }),
        ("Redactor::text", &|t: &str| redactor.text(t)),
    ];
    let cases = wrapped_cases();
    let kept = cases.iter().filter(|(_, w)| !w).count();
    assert!(
        kept >= 100 && cases.len() > 20_000,
        "{kept} of {}",
        cases.len()
    );
    let mut report = Vec::new();
    let mut detail = Vec::new();
    for (what, shown) in paths {
        let (mut leaked, mut widened) = (Vec::new(), Vec::new());
        for (typed, withheld) in &cases {
            let out = shown(typed);
            match (withheld, out.contains(OPAQUE)) {
                (true, true) => leaked.push(format!("{typed} -> {out}")),
                (false, false) => widened.push(format!("{typed} -> {out}")),
                _ => {}
            }
        }
        if leaked.is_empty() && widened.is_empty() {
            continue;
        }
        report.push(format!(
            "{what}: {} of {} leak, {} of {kept} widen",
            leaked.len(),
            cases.len(),
            widened.len()
        ));
        detail.extend(leaked.into_iter().take(5));
        detail.extend(widened.into_iter().take(5));
    }
    assert!(
        report.is_empty(),
        "{}\n--\n{}",
        report.join("\n"),
        detail.join("\n")
    );
}

/// TESTMARKER-13yf-header-kinds (bn-13yf round 16): every path reads
/// every field name (`Authorization`, `Proxy-Authorization`, `Cookie`,
/// `Set-Cookie`, a suffix form) in every spelling by its one header kind:
/// no value token of a multi-word or multi-cookie value survives, and the
/// scheme word and a `Set-Cookie` field's attributes are kept.
#[test]
fn every_path_masks_every_field_by_its_kind() {
    let redactor = Redactor::standard();
    let paths: [(&str, Shown<'_>); 4] = [
        ("message_for_record", &message_for_record),
        ("line error", &|t: &str| {
            let e = LineError::new(LineErrorKind::Extra(t.to_owned()), 0..t.len());
            format!("{e} {:?}", e.kind)
        }),
        ("scrub", &|t: &str| {
            String::from_utf8_lossy(&redactor.scrub(t.as_bytes())).into_owned()
        }),
        ("Redactor::text", &|t: &str| redactor.text(t)),
    ];
    let cases = scan::field_cases();
    assert!(cases.len() > 5_000, "{}", cases.len());
    let mut report = Vec::new();
    let mut detail = Vec::new();
    for (what, shown) in paths {
        let (mut leaked, mut lost) = (Vec::new(), Vec::new());
        for case in &cases {
            let out = shown(&case.text);
            if case.secrets.iter().any(|s| out.contains(s)) {
                leaked.push(format!("{} -> {out}", case.text));
            } else if case.kept.iter().any(|k| !out.contains(k)) {
                lost.push(format!("{} -> {out}", case.text));
            }
        }
        if leaked.is_empty() && lost.is_empty() {
            continue;
        }
        report.push(format!(
            "{what}: {} of {} leak, {} lose a scheme or attribute",
            leaked.len(),
            cases.len(),
            lost.len()
        ));
        detail.extend(leaked.into_iter().take(5));
        detail.extend(lost.into_iter().take(5));
    }
    assert!(
        report.is_empty(),
        "{}\n--\n{}",
        report.join("\n"),
        detail.join("\n")
    );
}

// ---- Container values (bn-oex6) ----------------------------------------------------

/// TESTMARKER-oex6-containers: every path withholds a sensitive key's
/// container value whole (`["s"]`, `{"a":"s"}`, nested, quotes and
/// brackets inside strings, cut or unbalanced: to the end of the line) and
/// keeps a non-sensitive key's ([`scan::container_cases`]); with 0 to
/// `WRAP_MOST` + 2 wrapper characters before the value or after a bare key
/// ([`scan::wrapper_count_cases`], th-iio7gz); with backslash runs before
/// brackets and quotes, in and out of strings ([`scan::backslash_cases`],
/// th-rvg6ax); each path that returns the text is idempotent on every case.
/// th-1p6cny: a sensitive value is every part glued after its separator,
/// to an allowlisted delimiter. For every name form and separator, a value
/// of 1 to 6 parts glued with no delimiter (words, containers of both
/// kinds, strings of every quote, wrapper runs, a mask, backslash runs,
/// stray closers, text outside ASCII, closed or cut), each part carrying
/// the canary, then a delimiter and `ok=KEEP`: on every path no canary
/// survives, the kept text does where every part closes (on the paths
/// that read a word with `=` as a query, where `,` and `;` join, when the
/// delimiter is white space), and a second pass changes nothing.
mod parts {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn every_path_withholds_every_part_of_a_value(
            name in 0..scan::PART_NAMES.len(),
            separator in 0..scan::PART_SEPARATORS.len(),
            parts in proptest::collection::vec(0..scan::PARTS.len(), 1..=6),
            delimiter in 0..scan::PART_DELIMITERS.len(),
        ) {
            let case = scan::parts_case(name, separator, &parts, delimiter);
            let redactor = Redactor::standard();
            let line_error = |t: &str| {
                let e = LineError::new(LineErrorKind::Extra(t.to_owned()), 0..t.len());
                format!("{e} {:?}", e.kind)
            };
            let scrub =
                |t: &str| String::from_utf8_lossy(&redactor.scrub(t.as_bytes())).into_owned();
            let text = |t: &str| redactor.text(t);
            // (path, shown, idempotent, reads words as queries).
            let paths: [(&str, Shown<'_>, bool, bool); 4] = [
                ("message_for_record", &message_for_record, true, true),
                ("line error", &line_error, false, true),
                ("scrub", &scrub, true, false),
                ("Redactor::text", &text, true, false),
            ];
            for (what, shown, idempotent, queries) in paths {
                let out = shown(&case.text);
                prop_assert!(
                    !out.contains(scan::PART_SECRET),
                    "{what}: {:?} -> {out:?}",
                    case.text
                );
                let keeps = case.provable && (case.spaced || !queries);
                prop_assert!(
                    !keeps || out.contains(scan::PART_KEPT),
                    "{what} widens: {:?} -> {out:?}",
                    case.text
                );
                if idempotent {
                    prop_assert_eq!(shown(&out), out, "{}: {:?}", what, case.text);
                }
            }
        }
    }
}

#[test]
fn every_path_withholds_every_container_value() {
    let redactor = Redactor::standard();
    let line_error = |t: &str| {
        let e = LineError::new(LineErrorKind::Extra(t.to_owned()), 0..t.len());
        format!("{e} {:?}", e.kind)
    };
    let scrub = |t: &str| String::from_utf8_lossy(&redactor.scrub(t.as_bytes())).into_owned();
    let text = |t: &str| redactor.text(t);
    // (path, shown, whether showing the shown text again changes nothing).
    let paths: [(&str, Shown<'_>, bool); 4] = [
        ("message_for_record", &message_for_record, true),
        ("line error", &line_error, false),
        ("scrub", &scrub, true),
        ("Redactor::text", &text, true),
    ];
    let cases: Vec<scan::ContainerCase> = scan::container_cases()
        .into_iter()
        .chain(scan::wrapper_count_cases())
        .chain(scan::backslash_cases())
        .chain(scan::unproven_cases())
        .chain(scan::fragment_cases())
        .collect();
    let kept = cases.iter().filter(|c| !c.withheld).count();
    assert!(
        kept >= 400 && cases.len() > 4_000,
        "{kept} of {}",
        cases.len()
    );
    let mut report = Vec::new();
    let mut detail = Vec::new();
    for (what, shown, idempotent) in paths {
        let (mut leaked, mut widened, mut unstable) = (Vec::new(), Vec::new(), Vec::new());
        for case in &cases {
            let out = shown(&case.text);
            match (case.withheld, out.contains(scan::CONTAINER_SECRET)) {
                (true, true) => leaked.push(format!("{:?} -> {out:?}", case.text)),
                (false, false) => widened.push(format!("{:?} -> {out:?}", case.text)),
                _ => {}
            }
            if idempotent && shown(&out) != out {
                unstable.push(format!("{:?} -> {out:?} -> {:?}", case.text, shown(&out)));
            }
        }
        if leaked.is_empty() && widened.is_empty() && unstable.is_empty() {
            continue;
        }
        report.push(format!(
            "{what}: {} of {} leak, {} of {kept} widen, {} not idempotent",
            leaked.len(),
            cases.len(),
            widened.len(),
            unstable.len()
        ));
        detail.extend(leaked.into_iter().take(5));
        detail.extend(widened.into_iter().take(5));
        detail.extend(unstable.into_iter().take(5));
    }
    assert!(
        report.is_empty(),
        "{}\n--\n{}",
        report.join("\n"),
        detail.join("\n")
    );
}

// ---- One name list ----------------------------------------------------------------

/// `(file, list, why)`: lists of production source that hold sensitive
/// names and are not the redactor's. None of them decides that a value is
/// shown: what is withheld is decided by `Redactor::is_sensitive_name`
/// alone (teapot-core's `EXACT` and `SUBSTRINGS`). A new entry needs a
/// reason a reviewer can check.
const OTHER_NAME_LISTS: &[(&str, &str, &str)] = &[
    (
        "teapot-engine/src/leads/oauth.rs",
        "TOKEN_NAMES",
        "query names that make a URL carry an OAuth token, to raise a lead; nothing is redacted by it (the lead names the parameter, never its value)",
    ),
    (
        "teapot-core/src/baseline.rs",
        "VOLATILE_KEYS",
        "JSON keys whose values vary as a whole, for the baseline comparison; nothing is redacted by it",
    ),
    (
        "teapot-core/src/shape/mod.rs",
        "INTERESTING_HEADERS",
        "request headers read as parameters of an endpoint's shape; their values are recorded through the redactor",
    ),
    (
        "teapot-core/src/codec/scan.rs",
        "SINGLETONS",
        "header names that may appear once (RFC 9110); a framing rule, nothing is redacted by it",
    ),
    (
        "teapot-core/src/macros/template.rs",
        "RESERVED",
        "template variable names a reference cannot use; nothing is redacted by it",
    ),
    (
        "teapot-core/src/session/login.rs",
        "TOKEN_KEYS",
        "where a login reply returns its bearer token, to capture it as a session secret",
    ),
    (
        "teapot-core/src/session/logged_out.rs",
        "MARKER_WORDS",
        "words that say a page is a sign-in page; nothing is redacted by it",
    ),
    (
        "teapot-core/src/correlate/value.rs",
        "CREDENTIAL_PARTS",
        "a correlation hint (a credential role); the capture uses it beside `is_sensitive_name`, only ever to keep more as a secret",
    ),
    (
        "teapot-core/src/correlate/headers.rs",
        "NOT_CANDIDATES",
        "headers the correlator does not read; nothing is redacted by it",
    ),
    (
        "teapot-engine/src/macros/record.rs",
        "NOT_COPIED",
        "request headers a recorded macro step does not copy; nothing is redacted by it",
    ),
    (
        "teapot-engine/src/race/mod.rs",
        "KNOWN",
        "fixed reason codes (`session-paused`); not names of a value",
    ),
    (
        "teapot-engine/src/commands/config.rs",
        "SECRET_WORDS",
        "config keys teapot refuses to store a value under (the value goes to the project database); a refusal, not a redaction",
    ),
    (
        "teapot-engine/src/commands/config.rs",
        "SECRET_SECTIONS",
        "config sections teapot refuses to store; a refusal, not a redaction",
    ),
    (
        "teapot-api/src/registry/schema.rs",
        "SECRET_WORDS",
        "argument names a command must declare secret (a registry check that fails the build); a declaration rule, not a redaction",
    ),
];

fn production_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if path.is_dir() {
            if !matches!(name, "tests" | "target" | "benches" | "examples") {
                production_files(&path, out);
            }
        } else if path.extension().is_some_and(|e| e == "rs") && name != "tests.rs" {
            out.push(path);
        }
    }
}

/// The source before its test module.
fn before_tests(source: &str) -> &str {
    source
        .find("#[cfg(test)]\nmod tests {")
        .map_or(source, |at| &source[..at])
}

/// The string literals of `code` (plain and raw), comments and character
/// literals skipped.
fn string_literals(code: &str) -> Vec<String> {
    let b = code.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let rest = &code[i..];
        if rest.starts_with("//") {
            i += rest.find('\n').unwrap_or(rest.len());
        } else if rest.starts_with("/*") {
            i += rest.find("*/").map_or(rest.len(), |e| e + 2);
        } else if (rest.starts_with("r\"") || rest.starts_with("r#"))
            && !code[..i]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            let hashes = rest[1..].chars().take_while(|&c| c == '#').count();
            if rest.as_bytes().get(1 + hashes) != Some(&b'"') {
                i += 1;
                continue;
            }
            let open = 2 + hashes;
            let close = format!("\"{}", "#".repeat(hashes));
            let end = rest[open..].find(&close).map_or(rest.len(), |e| open + e);
            out.push(rest[open..end].to_owned());
            i += (end + close.len()).min(rest.len());
        } else if rest.starts_with('"') {
            let mut j = 1;
            while j < rest.len() && rest.as_bytes()[j] != b'"' {
                j += if rest.as_bytes()[j] == b'\\' { 2 } else { 1 };
            }
            out.push(rest[1..j.min(rest.len())].to_owned());
            i += (j + 1).min(rest.len());
        } else if rest.starts_with('\'') {
            // A character literal (`'"'`, `'\''`); a lifetime has no close.
            let len = if rest.as_bytes().get(1) == Some(&b'\\') {
                rest[2..].find('\'').map(|e| e + 3)
            } else {
                rest.char_indices()
                    .nth(2)
                    .filter(|(_, c)| *c == '\'')
                    .map(|(e, _)| e + 1)
            };
            i += len.unwrap_or(1);
        } else {
            i += rest.chars().next().map_or(1, char::len_utf8);
        }
    }
    out
}

/// Each string-list constant: `(name, its strings)`.
fn string_lists(source: &str) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    for (at, _) in source.match_indices("&[&") {
        let head = &source[..at];
        let Some(decl) = head.rfind("const ").or_else(|| head.rfind("static ")) else {
            continue;
        };
        let decl_text = &source[decl..at];
        if decl_text.contains(';') || decl_text.contains('{') {
            continue;
        }
        let name: String = decl_text
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .trim_end_matches(':')
            .to_owned();
        let Some(open) = source[at..].find("= &[").map(|o| at + o + 4) else {
            continue;
        };
        let Some(close) = source[open..].find("];").map(|c| open + c) else {
            continue;
        };
        let items = string_literals(&source[open..close]);
        out.push((name, items));
    }
    out
}

/// A name: letters, digits, `_` and `-` only.
fn name_like(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Every string literal of `source` with a regex alternation `a|b` (one
/// `|`, not SQL's `||`) of two sensitive names.
fn name_alternations(source: &str) -> Vec<String> {
    let redactor = Redactor::standard();
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    string_literals(source)
        .into_iter()
        .filter(|s| {
            s.match_indices('|').any(|(at, _)| {
                let (left, right) = (&s[..at], &s[at + 1..]);
                if left.ends_with('|') || right.starts_with('|') {
                    return false;
                }
                let l = &left[left.trim_end_matches(word).len()..];
                let r = &right[..right.len() - right.trim_start_matches(word).len()];
                [l, r]
                    .iter()
                    .all(|w| w.len() > 2 && redactor.is_sensitive_name(w.as_bytes()))
            })
        })
        .collect()
}

/// TESTMARKER-13yf-one-name-list: the redactor's names are the only list
/// that decides what is withheld. No other list of production source holds
/// two or more sensitive names unless [`OTHER_NAME_LISTS`] says why it
/// redacts nothing, and no regex spells its own alternation of names (the
/// old core fallback's `password|passwd|secret|token|...`).
#[test]
fn there_is_exactly_one_sensitive_name_list() {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let redactor = Redactor::standard();
    let mut files = Vec::new();
    production_files(&crates, &mut files);
    let mut found = Vec::new();
    let mut seen = Vec::new();
    for path in &files {
        let shown = path
            .strip_prefix(&crates)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let source = std::fs::read_to_string(path).expect("read");
        let source = before_tests(&source);
        for (name, items) in string_lists(source) {
            let named = items
                .iter()
                .filter(|i| name_like(i) && redactor.is_sensitive_name(i.as_bytes()))
                .count();
            if named < 2 {
                continue;
            }
            if shown == "teapot-core/src/redact.rs"
                && matches!(name.as_str(), "EXACT" | "SUBSTRINGS")
            {
                seen.push(name);
                continue;
            }
            if OTHER_NAME_LISTS
                .iter()
                .any(|(f, n, _)| *f == shown && *n == name)
            {
                seen.push(format!("{shown} {name}"));
                continue;
            }
            found.push(format!(
                "{shown} `{name}`: a list of {named} sensitive names"
            ));
        }
        for alternation in name_alternations(source) {
            found.push(format!("{shown}: an alternation of names `{alternation}`"));
        }
    }
    assert!(
        found.is_empty(),
        "call `Redactor::is_sensitive_name` instead of a list of names of its own, or say in \
         OTHER_NAME_LISTS why the list redacts nothing:\n{}",
        found.join("\n")
    );
    assert!(
        seen.iter().any(|s| s == "EXACT") && seen.iter().any(|s| s == "SUBSTRINGS"),
        "{seen:?}"
    );
    for (file, name, why) in OTHER_NAME_LISTS {
        assert!(!why.is_empty(), "{file} {name}");
        assert!(
            seen.iter().any(|s| *s == format!("{file} {name}")),
            "{file} `{name}` is no longer a list of names: drop it from OTHER_NAME_LISTS"
        );
    }
}

// ---- One tokenizer (bn-13yf round 14) ---------------------------------------------

/// Names of scanning primitives for redaction: finding a key, decoding its
/// escapes, the separator, a value's end. They live in
/// `teapot-core::redact::scan` only; the round 14 change removed from
/// teapot-api `QuotedKey`, `quoted_keys`, `in_key`, `skip_space`,
/// `unescape_once`, `decode_json_escapes`, `header_value`,
/// `continued_end`, `param_value`, `key_value` and `value_after`, and from
/// the TUI log view `word_end`.
const SCANNING_PARTS: &[&str] = &[
    "quoted_key",
    "decode_json_escape",
    "closing_quote",
    "unescape",
];
const SCANNING_NAMES: &[&str] = &[
    "QuotedKey",
    "in_key",
    "skip_space",
    "header_value",
    "continued_end",
    "field_end",
    "param_value",
    "key_value",
    "value_after",
    "value_start",
    "word_end",
    "decode_key",
];

/// The scanning primitives `source` defines (a `fn`, `struct` or `enum` of
/// one of those names) or calls (a quote reader: `closing_quote(`,
/// `escaped_closing_quote(`).
fn scanning_primitives(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    for keyword in ["fn ", "struct ", "enum "] {
        for (at, _) in source.match_indices(keyword) {
            if source[..at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                continue;
            }
            let name: String = source[at + keyword.len()..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let lower = name.to_ascii_lowercase();
            if SCANNING_NAMES.contains(&name.as_str())
                || SCANNING_PARTS.iter().any(|p| lower.contains(p))
            {
                out.push(format!("{keyword}{name}"));
            }
        }
    }
    for call in ["closing_quote(", "decode_key("] {
        if source.contains(call) {
            out.push(format!("calls {call}"));
        }
    }
    out
}

/// TESTMARKER-13yf-one-tokenizer: teapot-api and the TUI keep policy only:
/// no production source of theirs defines a key, escape, separator or value
/// scanner, or reads a quote's end itself; they call
/// `teapot_core::redact::scan`.
#[test]
fn redaction_scanning_lives_only_in_teapot_core() {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut found = Vec::new();
    let mut read = 0;
    for krate in ["teapot-api", "teapot-tui"] {
        let mut files = Vec::new();
        production_files(&crates.join(krate).join("src"), &mut files);
        for path in files {
            let source = std::fs::read_to_string(&path).expect("read");
            read += 1;
            for hit in scanning_primitives(before_tests(&source)) {
                found.push(format!("{}: {hit}", path.display()));
            }
        }
    }
    assert!(read > 20, "{read} files read");
    assert!(
        found.is_empty(),
        "redaction scanning outside teapot-core::redact::scan; call scan::keys/scan::value:\n{}",
        found.join("\n")
    );
}

/// The guard finds what it is for.
#[test]
fn the_tokenizer_guard_finds_a_copy() {
    let copy = "fn quoted_keys(t: &str) {}\nstruct QuotedKey;\nfn value_after() {}\nfn x() { closing_quote(b, 0, b'\"'); }\nfn my_decode_json_escapes() {}";
    let hits = scanning_primitives(copy);
    for want in [
        "fn quoted_keys",
        "struct QuotedKey",
        "fn value_after",
        "calls closing_quote(",
        "fn my_decode_json_escapes",
    ] {
        assert!(hits.iter().any(|h| h == want), "{want}: {hits:?}");
    }
    assert_eq!(
        scanning_primitives("fn header_pairs() { scan::keys(b) }"),
        Vec::<String>::new()
    );
}

// ---- One header-kind decision (bn-13yf round 16) ---------------------------------

/// Parts of the names of a local header-kind decision: which names are a
/// whole field (`Authorization`), a cookie list (`Cookie`, `Set-Cookie`),
/// their schemes and attributes. They live in teapot-core only
/// (`Redactor::header_kind`, `mask_field`); the round 16 change removed
/// from teapot-api `HeaderKind` (its own enum and `HeaderKind::of`),
/// `is_credential_header` (its list of four names), `withhold_authorization`,
/// `is_auth_scheme` and `is_cookie_attribute`, and from the TUI log view
/// `LINE_KEYS`.
const HEADER_KIND_PARTS: &[&str] = &[
    "headerkind",
    "header_kind",
    "credential_header",
    "line_key",
    "auth_scheme",
    "cookie_attribute",
    "withhold_authorization",
    "set_cookie",
];

/// String literals that name a field kind, a scheme or a `Set-Cookie`
/// attribute (any case, `_` read as `-`): a list or a comparison of these
/// outside teapot-core is a second header-kind decision.
const HEADER_KIND_WORDS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "set-cookie",
    "bearer",
    "httponly",
    "samesite",
    "max-age",
];

/// Literals of [`HEADER_KIND_WORDS`] that are not a header-kind decision.
const HEADER_KIND_WORDS_ALLOWED: &[(&str, &str, &str)] = &[
    (
        "teapot-api/src/registry/schema.rs",
        "authorization",
        "`SECRET_WORDS`: argument names a command must declare secret (a registry check), not a header",
    ),
    (
        "teapot-tui/src/overlays/log_view.rs",
        "bearer",
        "`scheme_tokens`: a `Bearer` word anywhere in a log line hides the word after it, with no key (a token rule beside `header_kind`, which only hides more)",
    ),
];

/// The local header-kind decisions of `source`: a `fn`, `struct`, `enum`,
/// `const` or `static` named with a [`HEADER_KIND_PARTS`] part, and each
/// string literal that is a [`HEADER_KIND_WORDS`] word.
fn header_kind_decisions(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    for keyword in ["fn ", "struct ", "enum ", "const ", "static "] {
        for (at, _) in source.match_indices(keyword) {
            if source[..at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                continue;
            }
            let name: String = source[at + keyword.len()..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let lower = name.to_ascii_lowercase();
            if HEADER_KIND_PARTS.iter().any(|p| lower.contains(p)) {
                out.push(format!("{keyword}{name}"));
            }
        }
    }
    for literal in string_literals(source) {
        let word = literal.to_ascii_lowercase().replace('_', "-");
        if HEADER_KIND_WORDS.contains(&word.as_str()) {
            out.push(format!("\"{literal}\""));
        }
    }
    out
}

/// TESTMARKER-13yf-one-header-kind: teapot-api and the TUI ask teapot-core
/// how a value is read (`Redactor::header_kind`) and masked (`mask_field`);
/// no production source of theirs keeps a list of field names, schemes or
/// cookie attributes, or a predicate over them.
#[test]
fn header_kind_is_decided_only_in_teapot_core() {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut found = Vec::new();
    let mut allowed_seen = Vec::new();
    let mut read = 0;
    for krate in ["teapot-api", "teapot-tui"] {
        let mut files = Vec::new();
        production_files(&crates.join(krate).join("src"), &mut files);
        for path in files {
            let source = std::fs::read_to_string(&path).expect("read");
            read += 1;
            let shown = path.display().to_string();
            for hit in header_kind_decisions(before_tests(&source)) {
                let allowed = HEADER_KIND_WORDS_ALLOWED.iter().find(|(file, word, _)| {
                    shown.ends_with(file) && hit.to_ascii_lowercase() == format!("\"{word}\"")
                });
                match allowed {
                    Some(entry) => allowed_seen.push(entry.0),
                    None => found.push(format!("{shown}: {hit}")),
                }
            }
        }
    }
    assert!(read > 20, "{read} files read");
    assert!(
        found.is_empty(),
        "a header-kind decision outside teapot-core; ask `Redactor::header_kind` and mask with `mask_field`:\n{}",
        found.join("\n")
    );
    for (file, word, _) in HEADER_KIND_WORDS_ALLOWED {
        assert!(
            allowed_seen.contains(file),
            "{file} no longer holds {word:?}; drop it from HEADER_KIND_WORDS_ALLOWED"
        );
    }
}

/// The header-kind guard finds what it is for.
#[test]
fn the_header_kind_guard_finds_a_copy() {
    let copy = "const LINE_KEYS: &[&str] = &[\"cookie\", \"Set-Cookie\"];\nenum HeaderKind { A }\nfn is_credential_header(n: &str) -> bool { n.eq_ignore_ascii_case(\"proxy_authorization\") }\nfn is_cookie_attribute() {}";
    let hits = header_kind_decisions(copy);
    for want in [
        "const LINE_KEYS",
        "enum HeaderKind",
        "fn is_credential_header",
        "fn is_cookie_attribute",
        "\"Set-Cookie\"",
        "\"proxy_authorization\"",
    ] {
        assert!(hits.iter().any(|h| h == want), "{want}: {hits:?}");
    }
    assert_eq!(
        header_kind_decisions("fn header_pairs(r: &Redactor) { r.header_kind(n) }"),
        Vec::<String>::new()
    );
}

// ---- Message shape (bn-13yf round 15) --------------------------------------------

/// The message shapes of `literal` (a string literal of production source)
/// that read as a wrapped key to the redactor: a `(` group holding a format
/// placeholder (`{}`, `{code}`; not `{{`) closed by `)` with `:` or `=`
/// straight after (`refused ({code}): {message}`), or a literal that starts
/// with `):` or `)=` (a line built in pieces: `"refused ("`, code, `"): "`).
fn wrapped_key_shapes(literal: &str) -> Vec<String> {
    let mut out = Vec::new();
    if literal.starts_with("):") || literal.starts_with(")=") {
        out.push(literal.chars().take(40).collect());
    }
    let b = literal.as_bytes();
    for (open, _) in literal.match_indices('(') {
        let Some(len) = literal[open + 1..].find([')', '(']) else {
            continue;
        };
        let close = open + 1 + len;
        if b[close] != b')' || !matches!(b.get(close + 1), Some(b':' | b'=')) {
            continue;
        }
        let inner = literal[open + 1..close].replace("{{", "").replace("}}", "");
        // A quoted name (`t.on("{event}"):`) is no wrapped key: quotes are
        // not wrappers.
        if inner.contains('{') && !inner.contains(['"', '\'']) {
            out.push(literal[open..(close + 2).min(literal.len())].to_owned());
        }
    }
    out
}

/// TESTMARKER-13yf-message-shape: no production format string puts a value
/// in parentheses straight before `:` or `=` (`({code}): text`): it reads as
/// a wrapped key to the redactor, which then withholds the text after it.
#[test]
fn no_message_puts_a_value_in_parentheses_before_a_separator() {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    production_files(&crates, &mut files);
    let mut found = Vec::new();
    for path in &files {
        let source = std::fs::read_to_string(path).expect("read");
        for literal in string_literals(before_tests(&source)) {
            for shape in wrapped_key_shapes(&literal) {
                found.push(format!("{}: {shape}", path.display()));
            }
        }
    }
    assert!(files.len() > 200, "{} files", files.len());
    assert!(
        found.is_empty(),
        "reads as a wrapped key to the redactor; put the code at the end (`text (code)`) or after `;`:\n{}",
        found.join("\n")
    );
}

/// The shape guard finds what it is for.
#[test]
fn the_message_shape_guard_finds_the_old_shape() {
    for (literal, hits) in [
        ("refused ({code}): {message}", 1),
        ("cannot be used ({}{at}): {}", 1),
        ("x ({a}, exit {}): {}", 1),
        ("): ", 1),
        ("refused ({code}); {message}", 0),
        ("{text} ({code})", 0),
        ("Evidence ({{literal}}): x", 0),
        ("t.on(\"{event}\"): bad filter", 0),
    ] {
        assert_eq!(wrapped_key_shapes(literal).len(), hits, "{literal}");
    }
}
