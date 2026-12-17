//! The simulations behind the planted active issues.
//!
//! Small, bounded parsers that recognise the probes a check sends. Nothing here touches a shell, a
//! file, a database or the network: a "file" is a row of [`FILES`], a "table"
//! is [`PRODUCTS`], a "command" is a scan for a `sleep N` that only yields a
//! [`Duration`], and a "template" is a four-operator integer calculator.
//!
//! Owner: bn-1pp7 (M5, notes/m5-layout.md).

use std::time::Duration;

/// The longest delay any simulated sleep asks for.
///
/// A longer request is cut to this. The delay runs on the connection's timer (`Conn::pause`), so under the
/// lab runtime it is virtual and free; on real time it is at most this long.
pub const MAX_SLEEP: Duration = Duration::from_secs(10);

/// The delay of the control that is slow whatever the input.
pub const CONSTANT_DELAY: Duration = Duration::from_millis(400);

/// Escape `& < > " '` for HTML text and quoted attribute values.
#[must_use]
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Sleeps
// ---------------------------------------------------------------------------

/// A number of seconds from the start of `s`: digits, then an optional `.` and
/// up to three more digits. `None` when `s` does not start with a digit. At
/// most [`MAX_SLEEP`].
#[must_use]
pub fn leading_seconds(s: &str) -> Option<Duration> {
    let b = s.as_bytes();
    let int_len = b.iter().take_while(|c| c.is_ascii_digit()).count();
    if int_len == 0 {
        return None;
    }
    let whole: u64 = s[..int_len].parse().unwrap_or(u64::MAX);
    let mut ms = whole.saturating_mul(1000);
    if b.get(int_len) == Some(&b'.') {
        let mut scale = 100;
        for c in b[int_len + 1..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .take(3)
        {
            ms = ms.saturating_add(u64::from(c - b'0') * scale);
            scale /= 10;
        }
    }
    Some(Duration::from_millis(ms).min(MAX_SLEEP))
}

/// The delay a database would impose for `SLEEP(n)`, `pg_sleep(n)` or
/// `WAITFOR DELAY '0:0:n'` found in `input`; `None` when there is none.
#[must_use]
pub fn sql_sleep(input: &str) -> Option<Duration> {
    let lower = input.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find("sleep(") {
        let at = from + i + "sleep(".len();
        from = at;
        let arg = lower[at..].trim_start_matches([' ', '\t', '\'']);
        if let Some(d) = leading_seconds(arg) {
            return Some(d);
        }
    }
    let at = lower.find("waitfor delay")? + "waitfor delay".len();
    let arg = lower[at..].trim_start().strip_prefix('\'')?;
    let arg = arg.split('\'').next().unwrap_or("");
    // `h:m:s`: the last part is the seconds, the others are added as they come.
    let mut total = Duration::ZERO;
    for (part, unit) in arg.rsplit(':').zip([1_u64, 60, 3_600]) {
        let n = leading_seconds(part)?;
        total = total.saturating_add(n.saturating_mul(u32::try_from(unit).unwrap_or(1)));
    }
    Some(total.min(MAX_SLEEP))
}

/// The delay a shell would impose for an injected `sleep N` in `input`.
///
/// It is a `sleep` that follows a command separator (`;`, `|`, `&`, a newline, a
/// backtick or `$(`). A bare `sleep 3` with no separator is an argument, not a
/// command, and gives `None`. The command is never run.
#[must_use]
pub fn cmd_sleep(input: &str) -> Option<Duration> {
    let lower = input.to_ascii_lowercase();
    let b = lower.as_bytes();
    let mut from = 0;
    while let Some(i) = lower[from..].find("sleep") {
        let at = from + i;
        from = at + "sleep".len();
        let prev = b[..at].iter().rev().find(|c| !matches!(**c, b' ' | b'\t'));
        if !matches!(prev, Some(b';' | b'|' | b'&' | b'`' | b'(' | b'\n' | b'\r')) {
            continue;
        }
        let rest = &lower[from..];
        let arg = rest.trim_start_matches([' ', '\t']);
        if arg.len() == rest.len() {
            continue;
        }
        if let Some(d) = leading_seconds(arg) {
            return Some(d);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// The calculator behind the template engine
// ---------------------------------------------------------------------------

/// The longest expression the calculator reads.
pub const MAX_EXPR: usize = 128;
/// The deepest nesting of parentheses.
pub const MAX_DEPTH: usize = 16;
/// The longest string a template value may reach.
pub const MAX_STR: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Val {
    Int(i64),
    Str(String),
}

impl Val {
    fn show(&self) -> String {
        match self {
            Self::Int(n) => n.to_string(),
            Self::Str(s) => s.clone(),
        }
    }
}

struct Calc<'a> {
    src: &'a [u8],
    at: usize,
}

impl Calc<'_> {
    fn blank(&mut self) {
        while self.src.get(self.at).is_some_and(|c| *c == b' ') {
            self.at += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.blank();
        self.src.get(self.at).copied()
    }

    fn expr(&mut self, depth: usize) -> Option<Val> {
        let mut left = self.term(depth)?;
        while let Some(op @ (b'+' | b'-')) = self.peek() {
            self.at += 1;
            let right = self.term(depth)?;
            left = match (op, left, right) {
                (b'+', Val::Int(a), Val::Int(b)) => Val::Int(a.checked_add(b)?),
                (b'-', Val::Int(a), Val::Int(b)) => Val::Int(a.checked_sub(b)?),
                (b'+', Val::Str(a), Val::Str(b)) if a.len() + b.len() <= MAX_STR => {
                    Val::Str(a + &b)
                }
                _ => return None,
            };
        }
        Some(left)
    }

    fn term(&mut self, depth: usize) -> Option<Val> {
        let mut left = self.unary(depth)?;
        while let Some(op @ (b'*' | b'/' | b'%')) = self.peek() {
            self.at += 1;
            let right = self.unary(depth)?;
            left = match (op, left, right) {
                (b'*', Val::Int(a), Val::Int(b)) => Val::Int(a.checked_mul(b)?),
                (b'/', Val::Int(a), Val::Int(b)) => Val::Int(a.checked_div(b)?),
                (b'%', Val::Int(a), Val::Int(b)) => Val::Int(a.checked_rem(b)?),
                (b'*', Val::Int(n), Val::Str(s)) | (b'*', Val::Str(s), Val::Int(n)) => {
                    let n = usize::try_from(n).ok()?;
                    if s.len().checked_mul(n)? > MAX_STR {
                        return None;
                    }
                    Val::Str(s.repeat(n))
                }
                _ => return None,
            };
        }
        Some(left)
    }

    fn unary(&mut self, depth: usize) -> Option<Val> {
        if self.peek() == Some(b'-') {
            self.at += 1;
            return match self.unary(depth)? {
                Val::Int(n) => Some(Val::Int(n.checked_neg()?)),
                Val::Str(_) => None,
            };
        }
        self.atom(depth)
    }

    fn atom(&mut self, depth: usize) -> Option<Val> {
        match self.peek()? {
            b'(' => {
                if depth >= MAX_DEPTH {
                    return None;
                }
                self.at += 1;
                let v = self.expr(depth + 1)?;
                (self.peek()? == b')').then(|| self.at += 1)?;
                Some(v)
            }
            q @ (b'\'' | b'"') => {
                let start = self.at + 1;
                let len = self.src[start..].iter().position(|c| *c == q)?;
                if len > MAX_STR {
                    return None;
                }
                self.at = start + len + 1;
                Some(Val::Str(
                    String::from_utf8_lossy(&self.src[start..start + len]).into_owned(),
                ))
            }
            c if c.is_ascii_digit() => {
                let start = self.at;
                while self.src.get(self.at).is_some_and(u8::is_ascii_digit) {
                    self.at += 1;
                }
                let text = std::str::from_utf8(&self.src[start..self.at]).ok()?;
                Some(Val::Int(text.parse().ok()?))
            }
            _ => None,
        }
    }
}

/// Evaluate `src` with the calculator.
///
/// It knows integers, quoted strings, `+ - * / %`, unary `-` and
/// parentheses. `int * string` repeats the string. `None` for anything else
/// (an unknown name, an overflow, a division by zero, a result longer than
/// [`MAX_STR`], input longer than [`MAX_EXPR`]).
#[must_use]
pub fn eval_expr(src: &str) -> Option<String> {
    let src = src.trim();
    if src.is_empty() || src.len() > MAX_EXPR {
        return None;
    }
    let mut calc = Calc {
        src: src.as_bytes(),
        at: 0,
    };
    let v = calc.expr(0)?;
    calc.blank();
    (calc.at == src.len()).then(|| v.show())
}

/// The template syntaxes the engine knows: opening and closing delimiter.
pub const TEMPLATE_SYNTAXES: [(&str, &str); 4] =
    [("{{", "}}"), ("${", "}"), ("<%=", "%>"), ("#{", "}")];

/// The most expressions one template evaluates; later ones stay literal.
pub const MAX_EXPRESSIONS: usize = 16;

/// A rendered template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rendered {
    /// The output, HTML-escaped.
    pub text: String,
    /// How many expressions were evaluated.
    pub evaluated: usize,
}

/// A template expression the calculator could not evaluate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TemplateError;

/// Render `input` as a template: every `{{ e }}`, `${ e }`, `<%= e %>` and
/// `#{ e }` is replaced by the value of `e`; the rest is HTML-escaped.
///
/// # Errors
/// [`TemplateError`] when an expression is not one the calculator knows.
pub fn render(input: &str) -> Result<Rendered, TemplateError> {
    let mut text = String::new();
    let mut evaluated = 0;
    let mut rest = input;
    while evaluated < MAX_EXPRESSIONS {
        let next = TEMPLATE_SYNTAXES
            .iter()
            .filter_map(|(open, close)| rest.find(open).map(|i| (i, *open, *close)))
            .min_by_key(|(i, _, _)| *i);
        let Some((i, open, close)) = next else { break };
        let after = &rest[i + open.len()..];
        let Some(end) = after.find(close) else { break };
        text.push_str(&html_escape(&rest[..i]));
        let value = eval_expr(&after[..end]).ok_or(TemplateError)?;
        text.push_str(&html_escape(&value));
        evaluated += 1;
        rest = &after[end + close.len()..];
    }
    text.push_str(&html_escape(rest));
    Ok(Rendered { text, evaluated })
}

// ---------------------------------------------------------------------------
// The product table
// ---------------------------------------------------------------------------

/// One row of the in-memory `products` table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Product {
    /// Primary key.
    pub id: u32,
    /// Name.
    pub name: &'static str,
    /// Category.
    pub category: &'static str,
    /// Price in cents.
    pub price_cents: u32,
}

/// The table: three `tea` rows and two `kitchen` rows.
pub const PRODUCTS: [Product; 5] = [
    Product {
        id: 1,
        name: "teapot",
        category: "tea",
        price_cents: 2_500,
    },
    Product {
        id: 2,
        name: "tea strainer",
        category: "tea",
        price_cents: 900,
    },
    Product {
        id: 3,
        name: "tea tin",
        category: "tea",
        price_cents: 1_800,
    },
    Product {
        id: 4,
        name: "kettle",
        category: "kitchen",
        price_cents: 4_200,
    },
    Product {
        id: 5,
        name: "tea cosy",
        category: "kitchen",
        price_cents: 1_500,
    },
];

/// The row whose id is the text `id` exactly.
#[must_use]
pub fn product_by_id(id: &str) -> Option<&'static Product> {
    PRODUCTS.iter().find(|p| p.id.to_string() == id)
}

/// The rows of one category, compared as a literal (a parameterised query).
#[must_use]
pub fn rows_literal(category: &str) -> Vec<&'static Product> {
    PRODUCTS.iter().filter(|p| p.category == category).collect()
}

/// One side of a comparison: a quoted string (closed by the end of the input
/// when the closing quote is missing, as the query's own quote closes it) or a
/// number.
fn operand(s: &str) -> Option<(String, &str)> {
    let s = s.trim_start();
    if let Some(r) = s.strip_prefix('\'') {
        return Some(
            r.find('\'')
                .map_or_else(|| (r.to_owned(), ""), |i| (r[..i].to_owned(), &r[i + 1..])),
        );
    }
    let n = s.bytes().take_while(u8::is_ascii_digit).count();
    (n > 0).then(|| (s[..n].to_owned(), &s[n..]))
}

fn only_comment(s: &str) -> bool {
    let s = s.trim_start();
    s.is_empty() || s.starts_with("--") || s.starts_with('#') || s.starts_with("/*")
}

/// The rows of `WHERE category = '<input>'` with the input pasted in.
///
/// The tail after the first quote may be nothing or a comment (the base rows), or
/// `AND|OR <a> = <b>` / `<>` with numbers and quoted strings. Anything else is
/// a syntax error, which this blind endpoint hides: no rows.
#[must_use]
pub fn rows_boolean(input: &str) -> Vec<&'static Product> {
    let Some(quote) = input.find('\'') else {
        return rows_literal(input);
    };
    let base = rows_literal(&input[..quote]);
    let tail = input[quote + 1..].trim_start();
    if only_comment(tail) {
        return base;
    }
    let lower = tail.to_ascii_lowercase();
    let (is_and, rest) = if lower.starts_with("and ") || lower.starts_with("and(") {
        (true, &tail[3..])
    } else if lower.starts_with("or ") || lower.starts_with("or(") {
        (false, &tail[2..])
    } else if lower.starts_with("&&") {
        (true, &tail[2..])
    } else if lower.starts_with("||") {
        (false, &tail[2..])
    } else {
        return Vec::new();
    };
    let Some((left, rest)) = operand(rest) else {
        return Vec::new();
    };
    let rest = rest.trim_start();
    let (negate, rest) =
        if let Some(r) = rest.strip_prefix("<>").or_else(|| rest.strip_prefix("!=")) {
            (true, r)
        } else if let Some(r) = rest.strip_prefix('=') {
            (false, r)
        } else {
            return Vec::new();
        };
    let Some((right, rest)) = operand(rest) else {
        return Vec::new();
    };
    if !only_comment(rest) {
        return Vec::new();
    }
    let holds = (left == right) != negate;
    match (is_and, holds) {
        (true, true) | (false, false) => base,
        (true, false) => Vec::new(),
        (false, true) => PRODUCTS.iter().collect(),
    }
}

// ---------------------------------------------------------------------------
// The file tree
// ---------------------------------------------------------------------------

/// The fake `/etc/passwd`: the same text on every run, no real account.
pub const FAKE_PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
bin:x:2:2:bin:/bin:/usr/sbin/nologin\n\
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n\
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n";

/// The fake `win.ini`.
pub const FAKE_WIN_INI: &str =
    "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n";

/// The whole file tree: `(path from the root, content)`. The documents the
/// application serves live under `docs/`.
pub const FILES: &[(&str, &str)] = &[
    ("docs/readme.txt", "Welcome to the testbed documents.\n"),
    ("docs/faq.txt", "Q: Is this real?\nA: No, it is a lab.\n"),
    ("etc/passwd", FAKE_PASSWD),
    ("etc/hostname", "testbed\n"),
    ("windows/win.ini", FAKE_WIN_INI),
];

/// Where relative names start.
pub const DOCS_DIR: &str = "docs";

/// The path `name` names, from the root of the tree.
///
/// Segments are joined by `/`; `\` counts as `/`, text from a NUL on is dropped, a leading `/` or drive
/// letter (`C:`) starts at the root and any other name starts in
/// [`DOCS_DIR`], `.` and empty segments vanish, and `..` goes up one level and
/// stops at the root. Pure string work: no file system is asked.
#[must_use]
pub fn resolve(name: &str) -> String {
    let name = name.replace('\\', "/");
    let name = name.split('\0').next().unwrap_or("");
    let bytes = name.as_bytes();
    let drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let (rooted, name) = if drive {
        (true, &name[2..])
    } else {
        (name.starts_with('/'), name)
    };
    let mut parts: Vec<&str> = if rooted { Vec::new() } else { vec![DOCS_DIR] };
    for seg in name.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

/// The content of the file at `path` (as [`resolve`] gives it), compared
/// without regard to case.
#[must_use]
pub fn file_at(path: &str) -> Option<&'static str> {
    FILES
        .iter()
        .find(|(p, _)| p.eq_ignore_ascii_case(path))
        .map(|(_, c)| *c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seconds_are_read_and_cut() {
        assert_eq!(leading_seconds("3"), Some(Duration::from_secs(3)));
        assert_eq!(leading_seconds("0.25)"), Some(Duration::from_millis(250)));
        assert_eq!(
            leading_seconds("1.23456"),
            Some(Duration::from_millis(1234))
        );
        assert_eq!(leading_seconds("99999"), Some(MAX_SLEEP));
        assert_eq!(leading_seconds("99999999999999999999999"), Some(MAX_SLEEP));
        assert_eq!(leading_seconds("x"), None);
        assert_eq!(leading_seconds(""), None);
    }

    #[test]
    fn sql_sleeps_are_recognised() {
        let s3 = Some(Duration::from_secs(3));
        assert_eq!(sql_sleep("1 AND SLEEP(3)"), s3);
        assert_eq!(sql_sleep("1' AND sleep( 3 )-- -"), s3);
        assert_eq!(sql_sleep("1;SELECT pg_sleep(3)"), s3);
        assert_eq!(sql_sleep("1; WAITFOR DELAY '0:0:3'"), s3);
        assert_eq!(sql_sleep("1; waitfor delay '0:1:0'"), Some(MAX_SLEEP));
        assert_eq!(sql_sleep("1"), None);
        assert_eq!(sql_sleep("sleep(abc)"), None);
        assert_eq!(sql_sleep("waitfor delay 5"), None);
    }

    #[test]
    fn command_sleeps_need_a_separator() {
        let s3 = Some(Duration::from_secs(3));
        for yes in [
            "x;sleep 3",
            "x; sleep 3;",
            "x|sleep 3",
            "x && sleep 3",
            "x`sleep 3`",
            "x$(sleep 3)",
            "x\nsleep 3",
            "x & sleep 3 &",
        ] {
            assert_eq!(cmd_sleep(yes), s3, "{yes}");
        }
        for no in [
            "sleep 3",
            "asleep 3",
            "x;sleep",
            "x;sleep abc",
            "example.org",
            "",
        ] {
            assert_eq!(cmd_sleep(no), None, "{no}");
        }
    }

    #[test]
    fn the_calculator_does_arithmetic_and_nothing_else() {
        assert_eq!(eval_expr("7*191").as_deref(), Some("1337"));
        assert_eq!(eval_expr(" 2 + 3 * (4 - 1) ").as_deref(), Some("11"));
        assert_eq!(eval_expr("-5 % 3").as_deref(), Some("-2"));
        assert_eq!(eval_expr("7*'7'").as_deref(), Some("7777777"));
        assert_eq!(eval_expr("'a'+\"b\"").as_deref(), Some("ab"));
        for bad in [
            "",
            "1/0",
            "1%0",
            "9223372036854775807+1",
            "foo",
            "config.items()",
            "__import__('os')",
            "1 2",
            "(1",
            "1)",
            "'a'*1000",
            "7*-'7'",
            "2**3",
        ] {
            assert_eq!(eval_expr(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_calculator_is_bounded() {
        let deep = format!(
            "{}1{}",
            "(".repeat(MAX_DEPTH + 1),
            ")".repeat(MAX_DEPTH + 1)
        );
        assert_eq!(eval_expr(&deep), None);
        let ok = format!("{}1{}", "(".repeat(MAX_DEPTH), ")".repeat(MAX_DEPTH));
        assert_eq!(eval_expr(&ok).as_deref(), Some("1"));
        assert_eq!(eval_expr(&"1+".repeat(MAX_EXPR)), None, "too long");
        assert_eq!(eval_expr(&"(".repeat(100_000)), None);
    }

    #[test]
    fn every_template_syntax_renders_and_the_rest_is_escaped() {
        for (src, want) in [
            ("{{7*191}}", "1337"),
            ("${7*191}", "1337"),
            ("<%= 7*191 %>", "1337"),
            ("#{7*191}", "1337"),
            ("a<b>{{1+1}}c&d", "a&lt;b&gt;2c&amp;d"),
            ("{{1}}${2}", "12"),
        ] {
            assert_eq!(render(src).expect(src).text, want, "{src}");
        }
        assert_eq!(render("plain").expect("plain").evaluated, 0);
        assert_eq!(render("{{ unclosed").expect("literal").text, "{{ unclosed");
        assert_eq!(render("{{ config }}"), Err(TemplateError));
        let many = "{{1}}".repeat(MAX_EXPRESSIONS * 2);
        assert_eq!(render(&many).expect("bounded").evaluated, MAX_EXPRESSIONS);
    }

    fn names(rows: &[&Product]) -> Vec<&'static str> {
        rows.iter().map(|p| p.name).collect()
    }

    #[test]
    fn boolean_conditions_pick_the_rows() {
        let tea = ["teapot", "tea strainer", "tea tin"];
        assert_eq!(names(&rows_boolean("tea")), tea);
        assert_eq!(names(&rows_boolean("tea' AND '1'='1")), tea);
        assert_eq!(names(&rows_boolean("tea' AND 1=1-- -")), tea);
        assert_eq!(rows_boolean("tea' AND '1'='2").len(), 0);
        assert_eq!(rows_boolean("tea' AND 1=2#").len(), 0);
        assert_eq!(rows_boolean("nothing' OR '1'='1").len(), 5);
        assert_eq!(rows_boolean("nothing' OR 1=1 -- ").len(), 5);
        assert_eq!(rows_boolean("nothing' OR 1=2").len(), 0);
        assert_eq!(names(&rows_boolean("tea' AND 1<>2")), tea);
        assert_eq!(names(&rows_boolean("tea'-- -")), tea);
        // Syntax errors are hidden: no rows.
        for bad in [
            "tea'''",
            "tea' UNION SELECT 1",
            "tea' AND",
            "tea' AND 1",
            "tea' AND x=y",
        ] {
            assert!(rows_boolean(bad).is_empty(), "{bad}");
        }
        // The parameterised control reads the whole input as a name.
        assert_eq!(rows_literal("tea' AND '1'='1").len(), 0);
        assert_eq!(rows_literal("tea").len(), 3);
    }

    #[test]
    fn paths_resolve_over_the_tree_only() {
        assert_eq!(resolve("readme.txt"), "docs/readme.txt");
        assert_eq!(resolve("../etc/passwd"), "etc/passwd");
        assert_eq!(resolve("../../../../etc/passwd"), "etc/passwd");
        assert_eq!(resolve("/etc/passwd"), "etc/passwd"); // skip-guard: test data: a path given to the code under test, never looked up here
        assert_eq!(resolve("..\\..\\windows\\win.ini"), "windows/win.ini");
        assert_eq!(resolve("C:\\windows\\win.ini"), "windows/win.ini");
        assert_eq!(resolve("./a/./b/../readme.txt"), "docs/a/readme.txt");
        assert_eq!(resolve("../../etc/passwd\0.txt"), "etc/passwd");
        assert_eq!(file_at("etc/passwd"), Some(FAKE_PASSWD));
        assert_eq!(file_at("ETC/PASSWD"), Some(FAKE_PASSWD));
        assert_eq!(file_at("etc/shadow"), None);
        assert!(FAKE_PASSWD.starts_with("root:x:0:0:"));
    }

    #[test]
    fn escape_covers_the_five_characters() {
        assert_eq!(
            html_escape("<a href=\"x\">&'"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
    }
}
