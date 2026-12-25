//! Whether teapot can compile a pattern, and what that costs.
//!
//! The size limit of `regex` bounds the result and not the way there. With `(?i)` it
//! looks at every character of a class for its other case: 4 ms for `\S`, which is
//! two bytes of text, so a pattern of half a megabyte would take many minutes that
//! nothing can interrupt. So the cost is reckoned from the parsed pattern first, and
//! what is over the budget is not compiled.

use regex_automata::meta;
use regex_automata::util::syntax;
use regex_syntax::ast::{self, Ast, ClassPerlKind, ClassSetItem, Flag, FlagsItemKind, Visitor};

use super::MAX_PATTERN;

/// The unit is a byte of a compiled pattern; a MiB takes about 3 ms. For each byte of
/// the text, to parse it:
const TEXT: u64 = 64;
/// For each pattern, the empty one too:
const EACH: u64 = 4096;
/// For a class that has a name, to put its ranges together:
const NAMED: u64 = 64 << 10;
/// Characters that a class can have.
const EVERY: u64 = 0x11_0000;
/// Characters of `\w`, about.
const WORDS: u64 = 150_000;

/// Why a pattern is not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum No {
    /// `regex` does not read it.
    Syntax,
    /// Over [`MAX_PATTERN`] once compiled.
    TooLarge,
    /// The budget does not reach for it.
    TooDear,
}

#[cfg(test)]
thread_local! {
    /// How many patterns this thread parsed.
    pub(super) static PARSED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Compiles `pattern` and drops it, taking what it costs from `budget`. Once that is
/// used up, nothing is even parsed.
pub(super) fn compiles(pattern: &str, budget: &mut u64) -> Result<(), No> {
    let mut spend = |cost: u64| {
        let left = budget.checked_sub(cost);
        *budget = left.unwrap_or(0);
        left.map(|_| ()).ok_or(No::TooDear)
    };
    spend(EACH + pattern.len() as u64 * TEXT)?;
    #[cfg(test)]
    PARSED.set(PARSED.get() + 1);
    let parsed = ast::parse::Parser::new().parse(pattern);
    let parsed = parsed.map_err(|_| No::Syntax)?;
    let Ok(classes) = ast::visit(&parsed, Classes::default());
    spend(classes.cost())?;
    // As `regex::bytes` does it, which does not say how large the result is.
    let compiled = meta::Builder::new()
        .configure(
            meta::Config::new()
                .nfa_size_limit(Some(MAX_PATTERN))
                .hybrid_cache_capacity(MAX_PATTERN)
                .utf8_empty(false),
        )
        .syntax(syntax::Config::new().utf8(false))
        .build(pattern);
    match compiled {
        Ok(compiled) => spend(compiled.memory_usage() as u64),
        Err(error) if error.size_limit().is_some() => {
            spend(MAX_PATTERN as u64)?;
            Err(No::TooLarge)
        }
        Err(_) => Err(No::Syntax),
    }
}

/// The classes of a pattern.
#[derive(Default)]
struct Classes {
    /// Those with a name.
    named: u64,
    /// The characters of all together.
    characters: u64,
    /// `(?i)` is somewhere.
    any_case: bool,
}

impl Classes {
    const fn cost(&self) -> u64 {
        let folded = if self.any_case { self.characters } else { 0 };
        (self.named * NAMED).saturating_add(folded)
    }

    const fn named(&mut self, characters: u64) {
        self.named += 1;
        self.characters = self.characters.saturating_add(characters);
    }

    const fn perl(&mut self, class: &ast::ClassPerl) {
        self.named(match (&class.kind, class.negated) {
            (ClassPerlKind::Word, false) => WORDS,
            (ClassPerlKind::Digit | ClassPerlKind::Space, false) => 0,
            (_, true) => EVERY,
        });
    }

    fn flags(&mut self, flags: &ast::Flags) {
        let any_case = FlagsItemKind::Flag(Flag::CaseInsensitive);
        self.any_case |= flags.items.iter().any(|item| item.kind == any_case);
    }
}

impl Visitor for Classes {
    type Output = Self;
    type Err = std::convert::Infallible;

    fn finish(self) -> Result<Self, Self::Err> {
        Ok(self)
    }

    fn visit_pre(&mut self, ast: &Ast) -> Result<(), Self::Err> {
        match ast {
            Ast::Flags(set) => self.flags(&set.flags),
            Ast::Group(group) => {
                if let Some(flags) = group.flags() {
                    self.flags(flags);
                }
            }
            Ast::ClassPerl(class) => self.perl(class),
            Ast::ClassUnicode(_) => self.named(EVERY),
            _ => {}
        }
        Ok(())
    }

    fn visit_class_set_item_pre(&mut self, item: &ClassSetItem) -> Result<(), Self::Err> {
        match item {
            ClassSetItem::Range(range) => {
                let (first, last) = (u32::from(range.start.c), u32::from(range.end.c));
                self.characters += u64::from(last.saturating_sub(first)) + 1;
            }
            ClassSetItem::Perl(class) => self.perl(class),
            ClassSetItem::Unicode(_) => self.named(EVERY),
            _ => {}
        }
        Ok(())
    }
}
