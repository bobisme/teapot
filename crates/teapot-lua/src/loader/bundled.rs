//! The scripts compiled into the binary (plan 8.3; bn-3vtc), from
//! `crates/teapot-lua/bundled/*.lua` with `include_str!` (no new
//! dependency).
//!
//! A user or project file of the same name overrides one. Bundled scripts
//! are trusted as teapot's own: they need no approval.
//!
//! [`ALL`] is the scripts (loaded like any other, first); [`LIBRARY`] is the
//! bundled modules a script may `require` by name. Both are empty in M3:
//! the first bundled checks arrive with `t.check` in M5. To add one, put the
//! file in `crates/teapot-lua/bundled/` and a row here:
//!
//! ```text
//! Bundled { name: "security-headers", text: include_str!("../../bundled/security-headers.lua") },
//! ```
//!
//! Owner: bn-3vtc.

/// One file compiled into the binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bundled {
    /// The script's name (its file stem) or the module's `require` name.
    pub name: &'static str,
    /// The Lua source.
    pub text: &'static str,
}

/// The bundled scripts, in load order.
pub const ALL: &[Bundled] = &[
    // M5 (notes/m5-layout.md): each bone adds its rows directly under its own
    // slot, one file per row in `crates/teapot-lua/bundled/`, named by the
    // check family (`passive-headers.lua`, `active-xss.lua`, ...).
    // bn-3j26: passive security headers, cookies, CORS.
    Bundled {
        name: "passive-headers",
        text: include_str!("../../bundled/passive-headers.lua"),
    },
    Bundled {
        name: "passive-cookies",
        text: include_str!("../../bundled/passive-cookies.lua"),
    },
    Bundled {
        name: "passive-cors",
        text: include_str!("../../bundled/passive-cors.lua"),
    },
    // bn-3cr6: passive information disclosure and transport.
    Bundled {
        name: "passive-disclosure",
        text: include_str!("../../bundled/passive-disclosure.lua"),
    },
    Bundled {
        name: "passive-secrets",
        text: include_str!("../../bundled/passive-secrets.lua"),
    },
    Bundled {
        name: "passive-transport",
        text: include_str!("../../bundled/passive-transport.lua"),
    },
    // bn-zuh1: passive JWT and CSRF.
    Bundled {
        name: "passive-jwt",
        text: include_str!("../../bundled/passive-jwt.lua"),
    },
    Bundled {
        name: "passive-csrf",
        text: include_str!("../../bundled/passive-csrf.lua"),
    },
    // bn-1fcx: lead rules (per flow).
    Bundled {
        name: "lead-rules",
        text: include_str!("../../bundled/lead-rules.lua"),
    },
    // bn-1yet: active reflected XSS.
    Bundled {
        name: "active-xss",
        text: include_str!("../../bundled/active-xss.lua"),
    },
    // bn-3v0p: active SQL injection.
    Bundled {
        name: "active-sqli",
        text: include_str!("../../bundled/active-sqli.lua"),
    },
    // bn-1stm: active OS command injection.
    Bundled {
        name: "active-oscmd",
        text: include_str!("../../bundled/active-oscmd.lua"),
    },
    // bn-4xv0: active server-side template injection.
    Bundled {
        name: "active-ssti",
        text: include_str!("../../bundled/active-ssti.lua"),
    },
    // bn-3s39: active path traversal.
    Bundled {
        name: "active-path-traversal",
        text: include_str!("../../bundled/active-path-traversal.lua"),
    },
    // bn-3bdi: active XXE.
    Bundled {
        name: "active-xxe",
        text: include_str!("../../bundled/active-xxe.lua"),
    },
    // bn-j2ux: active open redirect, CRLF, header injection.
    Bundled {
        name: "active-redirect-crlf",
        text: include_str!("../../bundled/active-redirect-crlf.lua"),
    },
    // bn-3vn4: active host header injection, CORS origin reflection.
    Bundled {
        name: "active-host-cors",
        text: include_str!("../../bundled/active-host-cors.lua"),
    },
    // bn-1455: active exposed files.
    Bundled {
        name: "active-exposed",
        text: include_str!("../../bundled/active-exposed.lua"),
    },
    // bn-3bhm: second-order stored XSS and SSTI (opt-in, `--stored`).
    Bundled {
        name: "active-stored",
        text: include_str!("../../bundled/active-stored.lua"),
    },
    // bn-283t: blind SSRF, XXE, command and template injection with an
    // out-of-band callback (planned only with `[oob]`).
    Bundled {
        name: "active-oob",
        text: include_str!("../../bundled/active-oob.lua"),
    },
];

/// The bundled modules (`require("<name>")` from any script).
pub const LIBRARY: &[Bundled] = &[
    // bn-g3fx: what a passive check could see, for an honest "all clear".
    Bundled {
        name: "completeness",
        text: include_str!("../../bundled/completeness.lua"),
    },
    // bn-384g9: what a Content-Type says a body is.
    Bundled {
        name: "media-type",
        text: include_str!("../../bundled/media-type.lua"),
    },
];

/// The bundled module called `name`.
#[must_use]
pub fn library(name: &str) -> Option<&'static Bundled> {
    LIBRARY.iter().find(|b| b.name == name)
}

#[cfg(test)]
mod tests {
    use mlua::ObjectLike as _;
    use regex::Regex;
    use regex_syntax::ast::parse::Parser;
    use regex_syntax::ast::{Ast, Flag, GroupKind};
    use regex_syntax::hir::{Class, HirKind};

    use super::*;

    /// The reason for a piece that only ever goes into a larger pattern.
    const PIECE: &str = "a piece of a pattern that begins with `(?-u)`";

    /// The reason of a pattern on the markup of phpinfo's table.
    const CELL: &str = "a cell of phpinfo's table, whose markup is ASCII";

    /// The reason of a pattern that only a filter reads.
    const FILTER: &str = "a filter, which reads the page as text; the script has its own";

    /// The patterns with a class that may stop at a byte that is no UTF-8, and
    /// why that loses nothing.
    const CHARACTERS_ONLY: &[(&str, &str)] = &[
        (r"(?:[^0-9]|$)", PIECE),
        // The members of a Content-Type.
        (r#"([^;,\s"]+)"#, PIECE),
        // The lead rules on uploads and forms.
        (r#"(?:[^"\\\n]|\\[^\n]|\n[ \t])*"#, PIECE),
        (r#"(?:[^"\n]|\n[ \t]|""#, PIECE),
        (r#")"|([^;\s"]*))"#, PIECE),
        (
            r"(?i:(?:[^\n]*?[^\r\n][^\n]*\n)*?content-disposition:",
            PIECE,
        ),
        (r#"name=(?:"(?:(?:[^"\\\n]|\\[^\n])*?"#, PIECE),
        (r#"|_?token")|[^;\s"]*?"#, PIECE),
        (r#"|"[^"\n]*")"#, PIECE),
        (
            r"(?m)(?:^|[>\n])root:[^\r\n<:]*:0:0:",
            "a password hash is ASCII",
        ),
        (
            r#"(?i)^\s*[0-9.]*\s*[;,]?\s*(?:url\s*=\s*)?['"]?([^'"]*)"#,
            "an attribute comes from the HTML parser, which gives text",
        ),
        (r#"(?:\s|</?t[dh][^>]*>|=>|[=:'\"\]\[,>]){1,12}"#, CELL),
        (r"|<t[dh][^>]*>\s*", CELL),
        (r"\s*</t[dh]>\s*<t[dh][^>]*>\s*)", CELL),
        (
            r"(?:(?:^|[^A-Za-z0-9_])",
            "what stands before a variable's name in such a list is ASCII",
        ),
        (
            r"(?m)^https?://[^/\s:@]{1,64}:[^/\s@]{1,128}@",
            "git writes both parts percent-encoded; also a filter, which takes no bytes",
        ),
        (
            r"(?m)^(?://[^\s=]{1,100}:)?_(?:authToken|auth|password)\s*=",
            "a registry's address is ASCII; also a filter, which takes no bytes",
        ),
        (r"(?i)<title>[^<]{0,80}phpMyAdmin", FILTER),
        (r"(?i)<title>[^<]{0,80}adminer", FILTER),
        (
            r"(?m)^root:[^:\r\n]{0,128}:0:0:(?:[^\r\n]|(?-u:[^\r\n])){0,512}$",
            "a password hash is ASCII",
        ),
    ];

    /// The patterns in a script: its long strings, and of the quoted ones those
    /// handed to `re` directly, with a group in them, or with a negated class
    /// that is none of a Lua pattern's (a string method's, or one with a `%`).
    fn patterns(script: &str) -> Vec<String> {
        // Comments and both quotes are read too, so that a quote in one of them
        // opens no string.
        let tokens = Regex::new(concat!(
            r"(?s)--[^\n]*|\[\[(?<long>.*?)\]\]|\[=\[(?<level>.*?)\]=\]",
            r#"|(?<given>\bre\.\w+\(\s*)?(?<lua>:g?(?:match|sub|find)\(\s*)?(?:"(?<double>(?:[^"\\]|\\.)*)"|'(?<single>(?:[^'\\]|\\.)*)')"#
        ))
        .expect("a pattern");
        let mut out = Vec::new();
        for c in tokens.captures_iter(script) {
            if let Some(p) = c.name("long").or_else(|| c.name("level")) {
                out.push(p.as_str().to_owned());
            } else if let Some(p) = c.name("double").or_else(|| c.name("single")) {
                assert!(!p.as_str().contains('\n'), "lost at {:?}", p.as_str());
                let has = |part| p.as_str().contains(part);
                let class = has("[^") && !has("%") && c.name("lua").is_none();
                if c.name("given").is_some() || has("(?") || class {
                    out.push(p.as_str().replace("\\\\", "\\"));
                }
            }
        }
        // A filter reads the page as text, each such byte replaced.
        out.retain(|p| !p.contains("res.body"));
        out
    }

    /// The classes of `pattern` that take a character like `é` and stop at the
    /// byte it is in another charset: a dot, `[^<]`, `\S`, `\w`, `[^\s,]`. Not
    /// one inside `(?-u...)`, nor one beside its twin, `(?:[^<]|(?-u:[^<]))`.
    ///
    /// A piece of a pattern is read with the brackets it lacks. `Err` when it
    /// cannot be read at all.
    fn open(pattern: &str) -> Result<Vec<String>, String> {
        for lacks in 0..5 {
            for before in 0..=lacks {
                let whole = "(?:".repeat(before) + pattern + &")".repeat(lacks - before);
                if let Ok(ast) = Parser::new().parse(&whole) {
                    let mut out = Vec::new();
                    walk(&ast, &whole, &mut true, &mut out);
                    return Ok(out);
                }
            }
        }
        Err(format!("cannot be read: {pattern}"))
    }

    fn walk(ast: &Ast, whole: &str, unicode: &mut bool, out: &mut Vec<String>) {
        let text = |ast: &Ast| {
            let span = ast.span();
            whole[span.start.offset..span.end.offset].to_owned()
        };
        match ast {
            Ast::Empty(_) | Ast::Literal(_) | Ast::Assertion(_) => {}
            // Up to the end of the group it stands in.
            Ast::Flags(set) => *unicode = set.flags.flag_state(Flag::Unicode).unwrap_or(*unicode),
            Ast::Dot(_) | Ast::ClassUnicode(_) | Ast::ClassPerl(_) | Ast::ClassBracketed(_) => {
                let class = text(ast);
                if *unicode && takes_letters(&class) {
                    out.push(class);
                }
            }
            Ast::Repetition(r) => walk(&r.ast, whole, unicode, out),
            Ast::Group(g) => {
                let mut inner = match &g.kind {
                    GroupKind::NonCapturing(f) => f.flag_state(Flag::Unicode).unwrap_or(*unicode),
                    GroupKind::CaptureIndex(_) | GroupKind::CaptureName { .. } => *unicode,
                };
                walk(&g.ast, whole, &mut inner, out);
            }
            Ast::Alternation(a) => {
                let branches: Vec<String> = a.asts.iter().map(text).collect();
                for (branch, own) in a.asts.iter().zip(&branches) {
                    if !branches.contains(&format!("(?-u:{own})")) {
                        walk(branch, whole, unicode, out);
                    }
                }
            }
            Ast::Concat(c) => c.asts.iter().for_each(|a| walk(a, whole, unicode, out)),
        }
    }

    /// Whether a class, read by characters, takes a letter that is not ASCII.
    fn takes_letters(class: &str) -> bool {
        let hir = regex_syntax::parse(class).expect("a class by itself");
        let HirKind::Class(Class::Unicode(class)) = hir.kind() else {
            return false;
        };
        class.iter().any(|r| (r.start()..=r.end()).contains(&'é'))
    }

    #[test]
    fn the_guard_looks_at_each_class() {
        let open = |pattern| open(pattern).expect("a pattern");
        // th-zpaok7: what stands before the byte-aware part counts too.
        let title = r"(?is)<title[^>]{0,100}>((?:[^<]|(?-u:[^<])){0,200})</title>";
        assert_eq!(open(title), ["[^>]"]);
        assert_eq!(open(r"(?-u:.)(.)\w[\w-]\S"), [".", r"\w", r"[\w-]", r"\S"]);
        assert_eq!(open(r"(?:[^<]|(?-u:[^>]))"), ["[^<]"], "another's twin");
        assert_eq!(open(r"((?-u)a.|.)."), ["."], "the flag ends with its group");
        assert_eq!(open(r"(?-u:a(?u:.))"), ["."], "and may be taken back");
        for closed in [
            r"(?i-u)<a[^>]*>.\S",
            r"(?:.|(?-u:.)){0,9}",
            r"(?:(?-u:[^<])|[^<])",
            r"[a-z\d\s]\.[.*]",
        ] {
            assert_eq!(open(closed), Vec::<String>::new(), "{closed}");
        }
        // Pieces.
        assert_eq!(open(r#"|_?token")|[^;\s"]*?"#), [r#"[^;\s"]"#]);
        assert_eq!(open(r"(?:(?:^|[^A-Z])"), ["[^A-Z]"]);
    }

    /// What the module answers: the type, and whether a browser may render HTML.
    /// The second is also what teapot's own `may_render_html` says (bn-fgdv8).
    fn media_type(types: &[&[u8]]) -> (String, bool) {
        let lua = mlua::Lua::new();
        (crate::loader::check_setup(LIBRARY))(&lua).expect("setup");
        let text = library("media-type").expect("the module").text;
        let module: mlua::Table = lua.load(text).eval().expect("a module");
        let list = || {
            let values = types
                .iter()
                .map(|v| lua.create_string(v).expect("a string"));
            lua.create_sequence_from(values).expect("a list")
        };
        let html = module.call_function("html", list()).expect("an answer");
        let mut headers = teapot_core::flow::Headers::new();
        for value in types {
            headers.push("Content-Type", *value);
        }
        let own = teapot_core::sniff::may_render_html(&headers);
        assert_eq!(own, html, "may_render_html and media_type.html differ");
        (module.call_function("of", list()).expect("a type"), html)
    }

    #[test]
    fn the_media_type_is_the_first_and_html_is_any_a_browser_may_take() {
        for (types, of, html) in [
            (&[][..], "", false),
            (&[&b""[..]][..], "", false),
            (&[b"; charset=utf-8"], "", false),
            (&[b"text/html"], "text/html", true),
            (&[b" Text/HTML ;charset=utf-8"], "text/html", true),
            (&[b"application/xhtml+xml"], "application/xhtml+xml", true),
            (&[b"text/htmlx"], "text/htmlx", false),
            (&[b"\x0btext/html\x0b"], "text/html", true),
            // A list, whatever stands first, last or nowhere.
            (&[b"text/plain, text/html"], "text/plain", true),
            (&[b"text/html, text/plain"], "text/html", true),
            (&[b"text/plain;a=b,text/html;a=b"], "text/plain", true),
            (&[b"a/b, c/d , text/html"], "a/b", true),
            (&[b", text/html"], "text/html", true),
            (&[b"; a=b, text/plain"], "text/plain", false),
            (&[b"text/plain, x-text/html"], "text/plain", false),
            // Fields of their own.
            (&[b"text/plain", b"text/html"], "text/plain", true),
            (&[b"", b"text/plain"], "text/plain", false),
            // A parameter is no type, and quoted text is no list.
            (&[b"text/plain; note=\"text/html\""], "text/plain", false),
            (&[b"text/plain; a=\"b, text/html\""], "text/plain", false),
            (&[b"text/plain; a=\"\\\", text/html\""], "text/plain", false),
            (
                &[b"text/plain; a=\"\\\", text/html;b\""],
                "text/plain",
                false,
            ),
            (&[b"text/plain; a=\"b\\\\\", text/html"], "text/plain", true),
            (&[b"text/plain; a=\"\xe9,\", text/html"], "text/plain", true),
            // A quote that nothing closes takes the rest of its field.
            (&[b"text/plain; a=\"b, text/html"], "text/plain", false),
            (&[b"text/plain; a=\"b", b"text/html"], "text/plain", true),
        ] {
            let shown: Vec<_> = types.iter().map(|v| String::from_utf8_lossy(v)).collect();
            assert_eq!(media_type(types), (of.to_owned(), html), "{shown:?}");
        }
    }

    /// Nothing is counted, so nothing a server sends in front of it hides a type.
    #[test]
    fn no_length_hides_a_type() {
        for filler in [&b",\"\""[..], b", a/b", b";a=\"\\\"\"", b", ", b"; \xe9"] {
            let long = [&b"text/plain"[..], &filler.repeat(16_000), b", text/html"].concat();
            assert_eq!(media_type(&[&long]), ("text/plain".to_owned(), true));
        }
        let mut fields = vec![&b"image/png"[..]; 5_000];
        fields.push(b"text/html");
        assert_eq!(media_type(&fields), ("image/png".to_owned(), true));
    }

    /// bn-384g9: in `t.util.re` a dot or a class matches a character, and never
    /// a byte that is none: `[^<]*` ends at the `é` of a Latin-1 page. So a
    /// class that would take the `é` of a UTF-8 page stands inside `(?-u...)`,
    /// which is bytes, or beside its twin, `(?:[^<]|(?-u:[^<]))`, a character
    /// or such a byte, which keeps a limit in characters. A pattern with one
    /// that need not is listed with the reason.
    #[test]
    fn every_pattern_says_what_it_does_at_a_byte_that_is_no_utf8() {
        let mut met = vec![false; CHARACTERS_ONLY.len()];
        let mut open_ones = Vec::new();
        for script in ALL.iter().chain(LIBRARY) {
            for pattern in patterns(script.text) {
                let found = open(&pattern).unwrap_or_else(|why| vec![why]);
                if found.is_empty() {
                    continue;
                }
                match CHARACTERS_ONLY.iter().position(|(p, _)| *p == pattern) {
                    Some(i) => met[i] = true,
                    None => open_ones.push(format!("{}: {found:?} in {pattern}", script.name)),
                }
            }
        }
        assert!(open_ones.is_empty(), "undecided:\n{}", open_ones.join("\n"));
        assert!(met.iter().all(|m| *m), "a listed pattern is gone: {met:?}");
    }
}
