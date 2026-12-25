//! The expressions of a template: in `dsl` matchers and extractors, in the
//! `{{...}}` of its texts, and the `flow` that joins its requests.
//!
//! Parsed, never evaluated here. What does not parse, and a function that is not
//! in [`FUNCTIONS`], is a [`Bad`] that makes the template unsupported.

/// Most levels of brackets, calls and signs in one expression, those in its quoted
/// texts included.
pub const MAX_LEVELS: usize = 64;

/// Which signs the result of a function can have, for the places where a line break or
/// another control character does harm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signs {
    /// Never one of those, whatever goes in: a hash, a number, a truth value, or an
    /// encoding that keeps to one line.
    Safe,
    /// Those of its arguments, and no others.
    Arguments,
    /// One of those can come out of arguments that have none.
    Any,
}

/// The functions teapot takes, without `_` and in lower case, as a template may
/// write either (`to_lower`, `tolower`), and what they give: as in `dsl` v0.10.0, which
/// Nuclei 464f8b0 uses.
///
/// `base64_py` ends with a line break and has one after each 76 signs. `date_time` puts
/// numbers and names of months into its format and keeps the rest of it. The optional
/// texts of `rand_base` and `rand_char` are what they choose from, that of the
/// `rand_text` ones is what they leave out.
pub const FUNCTIONS: &[(&str, Signs)] = &[
    ("base64", Signs::Safe),
    ("base64decode", Signs::Any),
    ("base64py", Signs::Any),
    ("compareversions", Signs::Safe),
    ("concat", Signs::Arguments),
    ("contains", Signs::Safe),
    ("containsall", Signs::Safe),
    ("containsany", Signs::Safe),
    ("datetime", Signs::Arguments),
    ("endswith", Signs::Safe),
    ("equalsany", Signs::Safe),
    ("hexdecode", Signs::Any),
    ("hexencode", Signs::Safe),
    ("hmac", Signs::Safe),
    ("htmlescape", Signs::Arguments),
    ("htmlunescape", Signs::Any),
    ("icontains", Signs::Safe),
    ("index", Signs::Arguments),
    ("join", Signs::Arguments),
    ("len", Signs::Safe),
    ("md5", Signs::Safe),
    ("mmh3", Signs::Safe),
    ("randbase", Signs::Arguments),
    ("randchar", Signs::Arguments),
    ("randint", Signs::Safe),
    ("randtextalpha", Signs::Safe),
    ("randtextalphanumeric", Signs::Safe),
    ("randtextnumeric", Signs::Safe),
    ("regex", Signs::Safe),
    ("regexall", Signs::Safe),
    ("regexany", Signs::Safe),
    ("repeat", Signs::Arguments),
    ("replace", Signs::Arguments),
    ("replaceregex", Signs::Arguments),
    ("reverse", Signs::Arguments),
    ("sha1", Signs::Safe),
    ("sha256", Signs::Safe),
    ("sha512", Signs::Safe),
    ("split", Signs::Arguments),
    ("startswith", Signs::Safe),
    ("substr", Signs::Arguments),
    ("tolower", Signs::Arguments),
    ("tonumber", Signs::Safe),
    ("tostring", Signs::Arguments),
    ("toupper", Signs::Arguments),
    ("trim", Signs::Arguments),
    ("trimleft", Signs::Arguments),
    ("trimprefix", Signs::Arguments),
    ("trimright", Signs::Arguments),
    ("trimspace", Signs::Arguments),
    ("trimsuffix", Signs::Arguments),
    ("unixtime", Signs::Safe),
    ("urldecode", Signs::Any),
    ("urlencode", Signs::Safe),
];

/// An operator between two values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs, reason = "the names say it")]
pub enum Op {
    Or,
    And,
    Equal,
    NotEqual,
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
    Plus,
    Minus,
    Times,
    Modulo,
}

impl Signs {
    /// Those of the function with this name.
    pub(super) fn of(function: &str) -> Self {
        let known = FUNCTIONS.iter().find(|(name, _)| *name == function);
        known.map_or(Self::Any, |(_, signs)| *signs)
    }
}

impl Op {
    /// Those of the result: `+` joins texts, the others give a number or a truth value.
    pub(super) const fn signs(self) -> Signs {
        match self {
            Self::Plus => Signs::Arguments,
            Self::Or
            | Self::And
            | Self::Equal
            | Self::NotEqual
            | Self::Less
            | Self::LessOrEqual
            | Self::Greater
            | Self::GreaterOrEqual
            | Self::Minus
            | Self::Times
            | Self::Modulo => Signs::Safe,
        }
    }
}

/// A text with placeholders: `{{BaseURL}}/login`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Text(pub Vec<Part>);

/// A part of a [`Text`].
#[derive(Debug, Clone, PartialEq)]
pub enum Part {
    /// As it is.
    Plain(String),
    /// The value of what stands in `{{` and `}}`.
    Filled(Expr),
}

impl Text {
    /// Reads the placeholders of `text`: `{{...}}`, and `§name§`. One with nothing to
    /// fill in (`{{7*7}}`) is text, as with Nuclei, and so is a `{{` or `§` that
    /// nothing closes.
    ///
    /// # Errors
    ///
    /// [`Bad`] for a `{{...}}` that is no expression.
    pub fn parse(text: &str) -> Result<Self, Bad> {
        Self::parse_in(text, 0)
    }

    /// [`Self::parse`] for a text inside an expression, `level` levels deep.
    fn parse_in(text: &str, level: usize) -> Result<Self, Bad> {
        let mut parts = Vec::new();
        // What is read, from the last placeholder on, and what follows.
        let (mut plain, mut rest) = (String::new(), text);
        // How much of the text the last `}}` leaves behind it: looked for once, not at
        // each `{{`.
        let closed = text.rfind("}}").map_or(text.len(), |at| text.len() - at);
        while let Some(at) = rest.find(['{', '§']) {
            let (before, here) = rest.split_at(at);
            plain.push_str(before);
            let found = if here.starts_with('{') && here.len() <= closed {
                None
            } else {
                placeholder(here, level)?
            };
            let (expr, after) = match found {
                Some((expr, after)) if !expr.is_constant() => (expr, after),
                other => {
                    // All of a constant, or the one sign.
                    let one = here.chars().next().map_or(0, char::len_utf8);
                    let read = other.map_or(one, |(_, after)| here.len() - after.len());
                    let (literal, after) = here.split_at(read);
                    plain.push_str(literal);
                    rest = after;
                    continue;
                }
            };
            if !plain.is_empty() {
                parts.push(Part::Plain(std::mem::take(&mut plain)));
            }
            parts.push(Part::Filled(expr));
            rest = after;
        }
        plain.push_str(rest);
        if !plain.is_empty() {
            parts.push(Part::Plain(plain));
        }
        Ok(Self(parts))
    }

    /// Calls `see` with every name in its placeholders.
    pub fn names(&self, see: &mut dyn FnMut(&str)) {
        for part in &self.0 {
            if let Part::Filled(expr) = part {
                expr.names(see);
            }
        }
    }

    /// Calls `see` with every pattern in its placeholders.
    pub fn patterns(&self, see: &mut dyn FnMut(&Self)) {
        for part in &self.0 {
            if let Part::Filled(expr) = part {
                expr.patterns(see);
            }
        }
    }

    /// The text with `value` in place of every placeholder.
    #[must_use]
    pub fn sample(&self, value: &str) -> String {
        let parts = self.0.iter().map(|part| match part {
            Part::Plain(text) => text.as_str(),
            Part::Filled(_) => value,
        });
        parts.collect()
    }
}

/// The placeholder that `text` starts with, and what follows it.
fn placeholder(text: &str, level: usize) -> Result<Option<(Expr, &str)>, Bad> {
    // A name of a payload may have a `-`, which else is a minus.
    let sign = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let is_name = |name: &str| {
        name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && name.chars().all(sign)
    };
    if let Some(inner) = text.strip_prefix('§') {
        let name = inner.split_once('§').filter(|(name, _)| is_name(name));
        return Ok(name.map(|(name, after)| (Expr::Name(name.to_owned()), after)));
    }
    let Some(inner) = text.strip_prefix("{{") else {
        return Ok(None);
    };
    let Some((name, after)) = inner.split_once("}}") else {
        return Ok(None);
    };
    if is_name(name.trim()) {
        return Ok(Some((Expr::Name(name.trim().to_owned()), after)));
    }
    let mut parser = Parser {
        rest: inner.trim_start(),
        level,
    };
    let expr = parser.joined(0)?;
    let after = parser.rest.strip_prefix("}}");
    let after = after.ok_or(Bad::Syntax("something follows its end"))?;
    Ok(Some((expr, after)))
}

/// A parsed expression.
#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    /// A quoted text, its escapes resolved.
    Text(Text),
    /// A number.
    Number(f64),
    /// `true` or `false`.
    Bool(bool),
    /// A variable, a part of an answer, or an extracted value.
    Name(String),
    /// A function of [`FUNCTIONS`] and its arguments.
    Call(&'static str, Vec<Self>),
    /// `!value`.
    Not(Box<Self>),
    /// `-value`.
    Negative(Box<Self>),
    /// Two values and what joins them.
    Two(Op, Box<Self>, Box<Self>),
}

impl Expr {
    /// Whether it is the same whatever the target answers.
    fn is_constant(&self) -> bool {
        match self {
            Self::Text(_) | Self::Number(_) | Self::Bool(_) => true,
            Self::Name(_) | Self::Call(..) => false,
            Self::Not(value) | Self::Negative(value) => value.is_constant(),
            Self::Two(_, left, right) => left.is_constant() && right.is_constant(),
        }
    }

    /// Calls `see` with every name in it.
    pub fn names(&self, see: &mut dyn FnMut(&str)) {
        match self {
            Self::Number(_) | Self::Bool(_) => {}
            Self::Text(text) => text.names(see),
            Self::Name(name) => see(name),
            Self::Call(_, args) => args.iter().for_each(|arg| arg.names(see)),
            Self::Not(value) | Self::Negative(value) => value.names(see),
            Self::Two(_, left, right) => {
                left.names(see);
                right.names(see);
            }
        }
    }

    /// Calls `see` with every text that is the pattern of a `regex` function.
    pub fn patterns(&self, see: &mut dyn FnMut(&Text)) {
        match self {
            Self::Text(_) | Self::Number(_) | Self::Bool(_) | Self::Name(_) => {}
            Self::Call(name, args) => {
                let patterns = match *name {
                    "regex" => 0..1,
                    "replaceregex" => 1..2,
                    // The text comes first, then any number of patterns.
                    "regexall" | "regexany" => 1..args.len(),
                    _ => 0..0,
                };
                for (at, arg) in args.iter().enumerate() {
                    match arg {
                        Self::Text(text) if patterns.contains(&at) => see(text),
                        _ => arg.patterns(see),
                    }
                }
            }
            Self::Not(value) | Self::Negative(value) => value.patterns(see),
            Self::Two(_, left, right) => {
                left.patterns(see);
                right.patterns(see);
            }
        }
    }
}

/// Why an expression is not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bad {
    /// A function that is not in [`FUNCTIONS`], as written.
    Function(String),
    /// Not an expression teapot reads, and where it stops.
    Syntax(&'static str),
}

/// Parses one expression.
///
/// # Errors
///
/// [`Bad`].
pub fn parse(text: &str) -> Result<Expr, Bad> {
    let mut parser = Parser {
        rest: text.trim(),
        level: 0,
    };
    let expr = parser.joined(0)?;
    if parser.rest.is_empty() {
        Ok(expr)
    } else {
        Err(Bad::Syntax("something follows its end"))
    }
}

/// The operators by how tightly they bind, loosest first; within a level the
/// longer ones come first.
const LEVELS: &[&[(&str, Op)]] = &[
    &[("||", Op::Or)],
    &[("&&", Op::And)],
    &[
        ("==", Op::Equal),
        ("!=", Op::NotEqual),
        ("<=", Op::LessOrEqual),
        (">=", Op::GreaterOrEqual),
        ("<", Op::Less),
        (">", Op::Greater),
    ],
    &[("+", Op::Plus), ("-", Op::Minus)],
    &[("*", Op::Times), ("%", Op::Modulo)],
];

struct Parser<'a> {
    rest: &'a str,
    level: usize,
}

impl<'a> Parser<'a> {
    fn take(&mut self, token: &str) -> bool {
        let Some(rest) = self.rest.strip_prefix(token) else {
            return false;
        };
        self.rest = rest.trim_start();
        true
    }

    const fn down(&mut self) -> Result<(), Bad> {
        self.level += 1;
        if self.level > MAX_LEVELS {
            return Err(Bad::Syntax("it nests too deeply"));
        }
        Ok(())
    }

    /// Values joined by the operators of `level` and those that bind tighter.
    fn joined(&mut self, level: usize) -> Result<Expr, Bad> {
        let Some(operators) = LEVELS.get(level) else {
            return self.value();
        };
        let mut left = self.joined(level + 1)?;
        // A chain is as deep a tree as brackets would make.
        let before = self.level;
        while let Some(&(_, op)) = operators.iter().find(|(sign, _)| self.take(sign)) {
            self.down()?;
            let right = self.joined(level + 1)?;
            left = Expr::Two(op, Box::new(left), Box::new(right));
        }
        self.level = before;
        Ok(left)
    }

    fn value(&mut self) -> Result<Expr, Bad> {
        self.down()?;
        let value = self.one_value()?;
        self.level -= 1;
        Ok(value)
    }

    fn one_value(&mut self) -> Result<Expr, Bad> {
        if self.take("!") {
            return Ok(Expr::Not(Box::new(self.value()?)));
        }
        if self.take("-") {
            return Ok(Expr::Negative(Box::new(self.value()?)));
        }
        for (open, close) in [("(", ")"), ("{{", "}}")] {
            if self.take(open) {
                let inner = self.joined(0)?;
                return if self.take(close) {
                    Ok(inner)
                } else {
                    Err(Bad::Syntax("a bracket is not closed"))
                };
            }
        }
        match self.rest.bytes().next() {
            Some(quote @ (b'"' | b'\'' | b'`')) => {
                let text = self.quoted(quote)?;
                Text::parse_in(&text, self.level).map(Expr::Text)
            }
            Some(b'0'..=b'9' | b'.') => self.number(),
            Some(b) if b.is_ascii_alphabetic() || b == b'_' => self.word(),
            Some(_) => Err(Bad::Syntax("a sign teapot does not know")),
            None => Err(Bad::Syntax("it ends too soon")),
        }
    }

    fn quoted(&mut self, quote: u8) -> Result<String, Bad> {
        let mut out = String::new();
        let mut chars = self.rest.char_indices().skip(1);
        while let Some((at, c)) = chars.next() {
            if c == char::from(quote) {
                self.rest = self.rest.get(at + 1..).unwrap_or_default().trim_start();
                return Ok(out);
            }
            if c != '\\' || quote == b'`' {
                out.push(c);
                continue;
            }
            match chars.next() {
                Some((_, 'n')) => out.push('\n'),
                Some((_, 'r')) => out.push('\r'),
                Some((_, 't')) => out.push('\t'),
                Some((_, c @ ('\\' | '"' | '\'' | '`'))) => out.push(c),
                // `\d` in a pattern stays as it is.
                Some((_, c)) => out.extend(['\\', c]),
                None => break,
            }
        }
        Err(Bad::Syntax("a text is not closed"))
    }

    fn number(&mut self) -> Result<Expr, Bad> {
        let end = self
            .rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(self.rest.len());
        let (digits, rest) = self.rest.split_at(end);
        let number = digits.parse().map_err(|_| Bad::Syntax("a bad number"))?;
        self.rest = rest.trim_start();
        Ok(Expr::Number(number))
    }

    fn word(&mut self) -> Result<Expr, Bad> {
        // The one name with a `-` in it, which else is a minus.
        for name in ["interactsh-url", "interactsh_url"] {
            if self.take(name) {
                return Ok(Expr::Name("interactsh-url".to_owned()));
            }
        }
        let rest: &'a str = self.rest;
        let end = rest
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(rest.len());
        let (word, after) = rest.split_at(end);
        self.rest = after.trim_start();
        if !self.take("(") {
            return Ok(match word {
                "true" => Expr::Bool(true),
                "false" => Expr::Bool(false),
                _ => Expr::Name(word.to_owned()),
            });
        }
        let plain: String = word
            .chars()
            .filter(|c| *c != '_')
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let Some(&(function, _)) = FUNCTIONS.iter().find(|(name, _)| *name == plain) else {
            return Err(Bad::Function(word.to_owned()));
        };
        let mut args = Vec::new();
        if !self.take(")") {
            loop {
                args.push(self.joined(0)?);
                if self.take(")") {
                    break;
                }
                if !self.take(",") {
                    return Err(Bad::Syntax("arguments without a comma"));
                }
            }
        }
        Ok(Expr::Call(function, args))
    }
}

/// Which request blocks run: `http(1) && http(2)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Flow {
    /// The block with this number, from 1.
    Block(usize),
    /// `http()`: every block; true if one matched.
    Every,
    /// Runs it; true if it did not match.
    Not(Box<Self>),
    /// The second runs if the first matched.
    And(Box<Self>, Box<Self>),
    /// The second runs if the first did not match.
    Or(Box<Self>, Box<Self>),
}

/// Parses a `flow` that only joins the template's `blocks` request blocks.
/// `None` for anything else: a real script.
#[must_use]
pub fn flow(text: &str, blocks: usize) -> Option<Flow> {
    let mut parser = Parser {
        rest: text.trim(),
        level: 0,
    };
    let flow = parser.flow_or(blocks)?;
    // One statement, as people end them.
    parser.take(";");
    parser.rest.is_empty().then_some(flow)
}

impl Parser<'_> {
    fn flow_or(&mut self, blocks: usize) -> Option<Flow> {
        let mut left = self.flow_and(blocks)?;
        let before = self.level;
        while self.take("||") {
            self.down().ok()?;
            left = Flow::Or(Box::new(left), Box::new(self.flow_and(blocks)?));
        }
        self.level = before;
        Some(left)
    }

    fn flow_and(&mut self, blocks: usize) -> Option<Flow> {
        let mut left = self.flow_one(blocks)?;
        let before = self.level;
        while self.take("&&") {
            self.down().ok()?;
            left = Flow::And(Box::new(left), Box::new(self.flow_one(blocks)?));
        }
        self.level = before;
        Some(left)
    }

    fn flow_one(&mut self, blocks: usize) -> Option<Flow> {
        self.down().ok()?;
        let one = if self.take("!") {
            Flow::Not(Box::new(self.flow_one(blocks)?))
        } else if self.take("(") {
            let inner = self.flow_or(blocks)?;
            self.take(")").then_some(inner)?
        } else {
            if !(self.take("http") && self.take("(")) {
                return None;
            }
            let digits = |c: char| !c.is_ascii_digit();
            let end = self.rest.find(digits).unwrap_or(self.rest.len());
            let (block, rest) = self.rest.split_at(end);
            self.rest = rest.trim_start();
            let block = if block.is_empty() {
                Flow::Every
            } else {
                let block = block.parse().ok()?;
                (1..=blocks)
                    .contains(&block)
                    .then_some(Flow::Block(block))?
            };
            self.take(")").then_some(block)?
        };
        self.level -= 1;
        Some(one)
    }
}
