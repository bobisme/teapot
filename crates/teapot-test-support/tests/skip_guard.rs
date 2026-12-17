//! bn-1ct1r: a test that needs something of the host skips only through
//! `teapot_test_support::facility`.
//!
//! A skip written by hand passes silently wherever the facility is missing,
//! CI included: the real-sshd tests looked for `/usr/bin/sshd`, which Ubuntu
//! keeps in `/usr/sbin`, and skipped on every CI run. The facility check skips
//! with one counted `SKIPPED-ENV` line locally and fails under
//! `TEAPOT_REQUIRE_ALL_TESTS=1`.
//!
//! What it is (the lead's ruling, review cr-3hklae round 2): a lint over
//! reviewed test code that catches accidental ad-hoc skips. It is not a
//! boundary against test code written to evade it: a test author can always
//! write a test with no assertion. The runtime guarantee is elsewhere: every
//! facility probe goes through `facility`, which fails under
//! `TEAPOT_REQUIRE_ALL_TESTS=1`. A skip that needs deliberately obfuscated
//! test code is out of scope.
//!
//! The guard parses every Rust file under `crates/` (syn). It has two rules.
//!
//! **The first rule, the boundary (review round 3): test code does not probe
//! the host.** In test code (files under a `tests` directory, the files of
//! `teapot-test-support/src` but `facility.rs`, `cfg(..test..)` modules and
//! test functions), wherever it is and whatever control flow is around it,
//! each of these is a finding unless it carries `// skip-guard: <reason>` on
//! its line or the line above:
//!
//! - a string literal that names a place on the host (review round 5): it
//!   is a host root (`/usr`, `/bin`, `/sbin`, `/etc`, `/opt`, `/var`,
//!   `/lib`, `/lib64`, `/lib32`, `/home`, `/nix`, `/snap`, `/run`, `/root`,
//!   `/boot`, `/srv`, `/mnt`, `/media`, `/sys`, `/proc`) or starts with one
//!   and `/`. Its use does not matter: in code, a const or static, an
//!   attribute, or a macro's tokens (read as tokens, so a body that does not
//!   parse as Rust counts too). No collection or data flow can carry one
//!   unseen, because the literal itself is the finding. Under `/proc`, the
//!   test's own processes are not the host: `/proc` itself, a pid by
//!   `format!` (`/proc/{pid}/..`), `/proc/self/fd`, `/task` and `/stat`, and
//!   `/proc/net/..`. `/`, URL paths (`/api/..`), `/dev/null` and paths the
//!   test made (no literal) are not host places either;
//! - a `Command::new(..)` run (`status`, `output`, `spawn`) of a program that
//!   is not the product or this test binary, whose result is read without
//!   failing on its error (`is_ok`, `ok`, `map_or*`, `unwrap_or*`,
//!   `map_err`, a `match`, `if let` or `let .. else`). `.expect(..)`, `?` in
//!   a test, and `unwrap` fail on it and do not count;
//! - an IPv6 bind (`[::1]`, `Ipv6Addr`) read the same way;
//! - `which(..)`, `getuid`/`geteuid`, and `env::var`/`var_os` of `DISPLAY`,
//!   `WAYLAND_DISPLAY`, `NEXTEST`, `CI`, `GITHUB_ACTIONS`, `SUDO_USER` or
//!   `XDG_RUNTIME_DIR`.
//!
//! Macro bodies are code too (review round 4): for the calls above and the
//! second rule, every macro in test code is parsed as comma-separated
//! expressions, else one expression, else statements, else fragment by
//! fragment (with a `matches!` guard after `if`), and walked as ordinary
//! code.
//!
//! With no host path and no raw probe in test code, no control-flow shape can
//! turn one into a skip: what a test learns about the host comes from
//! `facility`, which fails under REQUIRE. The rule's own file (this one) and
//! `facility.rs` are not checked by it.
//!
//! **The second rule, a net for exits** (rounds 1 and 2):
//!
//! - In every `#[test]` function (any attribute whose last segment is
//!   `test`, in any file), every exit that passes the test must be decided by
//!   a facility check, wherever it is in the test. The exits: `return`,
//!   `return Ok(..)`, `std::process::exit`, the `return` of a `let .. else`,
//!   and a `break` (labelled or not) out of a loop that no assertion follows
//!   (in its block or a block around it): such a `break` skips what the loop
//!   would have checked and ends the test, as a `return` does. A `return
//!   Err(..)` and a `?` fail the test and are no skip; `continue` is not an
//!   exit.
//! - Decided by a facility check: the guard of the nearest `if`, `match` arm
//!   (scrutinee or arm guard) or `let .. else` IS the facility's answer:
//!   a facility call, or a name bound by `let name = <facility answer>`,
//!   through `!`, parentheses, `&`, `is_some`/`is_none`/`is_ok`/`is_err` and
//!   `if let PAT =`. `&&` and `||` count only when every side is decided so:
//!   a facility call joined with a raw probe (`!has(Curl) ||
//!   !Path::new(sshd).exists()`) is a finding.
//! - A facility call is a call of `has`, `needs`, `find`, `probe` or
//!   `needs_for_qualification` through a path with a `facility` segment or a
//!   name the file imports from one and does not define, or a call of a
//!   helper that is *backed*: every function of that name calls a facility
//!   function or a backed helper.
//! - A backed helper a test's exit relied on is checked in turn: each of its
//!   exits that says "do not run" (`return false`, `return None`, `return
//!   Err(..)`, `?`) must be decided the same way, and so must every answer
//!   it gives: its last expression, and every branch of an `if`, `match` or
//!   block there, unless the branch is `true`, `Some(..)` or `Ok(..)`. A
//!   helper whose result goes into `needs(.., probe)` is not checked: its
//!   failure is the facility's reason, and fails under REQUIRE.
//! - Any other exit says why on its line or the line above:
//!   `// skip-guard: <reason>` (a role gated on its variable, a polling loop
//!   that ends when its wait is met).
//! - In test code (files under a `tests` directory, `cfg(..test..)` modules
//!   and test functions), a print whose text says "skip", "unavailable",
//!   "not installed", "cannot run" or "missing" fails too: a case left out
//!   by a `match` or an `if` without an exit (a partial skip).
//!
//! Known forms neither rule catches, each needing test code written to hide
//! a probe: a host path built without a host-root literal (an environment
//! variable such as `HOME` or `PATH` joined at run time, text read from a
//! file, a path assembled from pieces such as `["/", "usr"].join("")` or
//! `concat!`); a program run whose result is read through a struct or a
//! helper rather than at the call; a program run, `which` or `getuid`
//! inside a macro body that parses as none of the forms above (a DSL such
//! as `json!`'s object syntax), and inside `macro_rules!` definitions (their
//! bodies are templates, seen only where the macro is called);
//! the control-flow forms the second rule leaves (assertions under an `if`
//! with no exit, `continue`, exits in closures and nested items).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::Span;
use quote::ToTokens as _;
use syn::spanned::Spanned as _;
use syn::visit::{self, Visit};

/// The facility functions.
const PRIMITIVES: [&str; 5] = ["has", "needs", "find", "probe", "needs_for_qualification"];

/// The marker that lets one exit be.
const ALLOW: &str = "// skip-guard:";

/// Words of a print that reports a skip.
const SKIP_WORDS: [&str; 5] = [
    "skip",
    "unavailable",
    "not installed",
    "cannot run",
    "missing",
];

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    for entry in entries {
        let entry = entry.expect("a directory entry");
        let path = entry.path();
        let name = entry.file_name();
        if path.is_dir() {
            if name != "target" && name != ".git" {
                sources(&path, out);
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

// ---- one file ---------------------------------------------------------------

struct File {
    name: String,
    lines: Vec<String>,
    ast: syn::File,
    /// Names imported from a path with a `facility` segment.
    imported: HashSet<String>,
    /// Names of the functions this file defines (any level).
    own: HashSet<String>,
}

impl File {
    fn parse(name: &str, text: &str) -> Result<Self, String> {
        let ast = syn::parse_file(text).map_err(|e| format!("{name}: does not parse: {e}"))?;
        let mut imports = Imports::default();
        imports.visit_file(&ast);
        let mut defs = Defs::default();
        defs.visit_file(&ast);
        Ok(Self {
            name: name.to_owned(),
            lines: text.lines().map(str::to_owned).collect(),
            ast,
            imported: imports.names,
            own: defs.fns.into_iter().map(|d| d.name).collect(),
        })
    }

    /// True when line `line` (1-based) or the line above holds the marker.
    fn marked(&self, line: usize) -> bool {
        let at = |n: usize| {
            n.checked_sub(1)
                .and_then(|i| self.lines.get(i))
                .is_some_and(|l| l.contains(ALLOW))
        };
        at(line) || (line > 1 && at(line - 1) && self.lines[line - 2].trim().starts_with(ALLOW))
    }
}

#[derive(Default)]
struct Imports {
    names: HashSet<String>,
}

impl Imports {
    fn tree(&mut self, tree: &syn::UseTree, under_facility: bool) {
        match tree {
            syn::UseTree::Path(p) => {
                self.tree(&p.tree, under_facility || p.ident == "facility");
            }
            syn::UseTree::Name(n) if under_facility => {
                self.names.insert(n.ident.to_string());
            }
            syn::UseTree::Rename(r) if under_facility => {
                self.names.insert(r.rename.to_string());
            }
            syn::UseTree::Group(g) => {
                for t in &g.items {
                    self.tree(t, under_facility);
                }
            }
            _ => {}
        }
    }
}

impl<'ast> Visit<'ast> for Imports {
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        self.tree(&item.tree, false);
    }
}

/// A function or method with a body.
struct Def {
    name: String,
    attrs: Vec<syn::Attribute>,
    block: syn::Block,
    /// Inside a `cfg(..test..)` module or a `tests` file.
    in_test_code: bool,
}

#[derive(Default)]
struct Defs {
    fns: Vec<Def>,
    test_cfg: usize,
}

fn cfg_test(attrs: &[syn::Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| a.path().is_ident("cfg") && a.meta.to_token_stream().to_string().contains("test"))
}

fn is_test(attrs: &[syn::Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| a.path().segments.last().is_some_and(|s| s.ident == "test"))
}

impl Defs {
    fn push(&mut self, name: &syn::Ident, attrs: &[syn::Attribute], block: &syn::Block) {
        self.fns.push(Def {
            name: name.to_string(),
            attrs: attrs.to_vec(),
            block: block.clone(),
            in_test_code: self.test_cfg > 0 || cfg_test(attrs) || is_test(attrs),
        });
    }
}

impl<'ast> Visit<'ast> for Defs {
    fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
        let t = cfg_test(&m.attrs);
        self.test_cfg += usize::from(t);
        visit::visit_item_mod(self, m);
        self.test_cfg -= usize::from(t);
    }
    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        let t = cfg_test(&i.attrs);
        self.test_cfg += usize::from(t);
        visit::visit_item_impl(self, i);
        self.test_cfg -= usize::from(t);
    }
    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        self.push(&f.sig.ident, &f.attrs, &f.block);
        visit::visit_item_fn(self, f);
    }
    fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
        self.push(&f.sig.ident, &f.attrs, &f.block);
        visit::visit_impl_item_fn(self, f);
    }
    fn visit_trait_item_fn(&mut self, f: &'ast syn::TraitItemFn) {
        if let Some(block) = &f.default {
            self.push(&f.sig.ident, &f.attrs, block);
        }
        visit::visit_trait_item_fn(self, f);
    }
}

// ---- what is a facility call ---------------------------------------------------

/// Which helper names are backed, over every file.
struct World {
    backed: HashSet<String>,
}

fn last_ident(path: &syn::Path) -> Option<String> {
    path.segments.last().map(|s| s.ident.to_string())
}

/// A direct call of a facility function from `file`.
fn primitive(file: &File, call: &syn::ExprCall) -> bool {
    let syn::Expr::Path(p) = &*call.func else {
        return false;
    };
    let Some(name) = last_ident(&p.path) else {
        return false;
    };
    if !PRIMITIVES.contains(&name.as_str()) {
        return false;
    }
    let through_module = p.path.segments.iter().any(|s| s.ident == "facility");
    through_module
        || (p.path.segments.len() == 1
            && file.imported.contains(&name)
            && !file.own.contains(&name))
}

/// What a condition holds: a facility call outside helpers, the backed
/// helpers it calls (outside the arguments of a facility call), and the
/// names it reads.
#[derive(Default)]
struct Cond {
    direct: bool,
    helpers: BTreeSet<String>,
    names: HashSet<String>,
}

struct CondScan<'a> {
    file: &'a File,
    world: &'a World,
    out: Cond,
    in_primitive: usize,
}

impl<'ast> Visit<'ast> for CondScan<'_> {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if primitive(self.file, call) {
            self.out.direct = true;
            self.in_primitive += 1;
            visit::visit_expr_call(self, call);
            self.in_primitive -= 1;
            return;
        }
        if let syn::Expr::Path(p) = &*call.func
            && let Some(name) = last_ident(&p.path)
            && self.world.backed.contains(&name)
            && self.in_primitive == 0
        {
            self.out.helpers.insert(name);
        }
        visit::visit_expr_call(self, call);
    }
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let name = call.method.to_string();
        if self.world.backed.contains(&name) && self.in_primitive == 0 {
            self.out.helpers.insert(name);
        }
        visit::visit_expr_method_call(self, call);
    }
    fn visit_expr_path(&mut self, p: &'ast syn::ExprPath) {
        if p.path.segments.len() == 1 {
            self.out.names.insert(p.path.segments[0].ident.to_string());
        }
        visit::visit_expr_path(self, p);
    }
}

/// Whether `block` calls a facility function or a backed helper anywhere.
fn calls_facility(file: &File, backed: &HashSet<String>, block: &syn::Block) -> bool {
    let world = World {
        backed: backed.clone(),
    };
    let mut s = CondScan {
        file,
        world: &world,
        out: Cond::default(),
        in_primitive: 0,
    };
    s.visit_block(block);
    s.out.direct || !s.out.helpers.is_empty()
}

/// The names whose every definition calls the facility (a fixed point).
fn backed_names(files: &[File]) -> HashSet<String> {
    let mut defs: BTreeMap<String, Vec<(&File, syn::Block)>> = BTreeMap::new();
    for file in files {
        let mut d = Defs::default();
        d.visit_file(&file.ast);
        for def in d.fns {
            defs.entry(def.name).or_default().push((file, def.block));
        }
    }
    let mut backed: HashSet<String> = HashSet::new();
    loop {
        let before = backed.len();
        for (name, all) in &defs {
            if PRIMITIVES.contains(&name.as_str()) && backed.contains(name) {
                continue;
            }
            if !backed.contains(name)
                && all
                    .iter()
                    .all(|(file, block)| calls_facility(file, &backed, block))
            {
                backed.insert(name.clone());
            }
        }
        if backed.len() == before {
            return backed;
        }
    }
}

// ---- the exits ------------------------------------------------------------------

/// What kind of function is walked.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    /// A `#[test]`: an exit passes the test.
    Test,
    /// A backed helper a test's exit relied on: an exit says "do not run".
    Helper,
}

struct Walk<'a> {
    file: &'a File,
    world: &'a World,
    role: Role,
    fn_name: String,
    /// The guard of the nearest `if`, `match` arm or `let .. else`: does it
    /// hold a facility check?
    guards: Vec<bool>,
    /// Names bound by `let name = <facility call>`, per block, with the
    /// helpers each one's value relied on.
    bound: Vec<BTreeMap<String, BTreeSet<String>>>,
    /// Helpers an accepted exit relied on.
    relied: BTreeSet<String>,
    /// Per enclosing statement: an assertion follows it in its block or in
    /// a block around it (review round 2: a `break` with none after it is an
    /// exit).
    after: Vec<bool>,
    /// The loops around the walk: label, and whether an assertion follows.
    loops: Vec<(Option<String>, bool)>,
    bad: Vec<String>,
}

impl Walk<'_> {
    /// Whether the facility decides `cond` (review round 2): `cond` is a
    /// facility call or a name bound to one, through `!`, parentheses,
    /// `&`, `is_some`/`is_none`/`is_ok`/`is_err`, `let PAT =`, and `&&`/`||`
    /// only when every side is decided so. A facility call joined with a raw
    /// probe is not. Notes the helpers it relied on.
    fn check(&mut self, cond: &syn::Expr) -> bool {
        use syn::{BinOp, Expr, UnOp};
        match cond {
            Expr::Unary(u) if matches!(u.op, UnOp::Not(_)) => self.check(&u.expr),
            Expr::Paren(p) => self.check(&p.expr),
            Expr::Group(g) => self.check(&g.expr),
            Expr::Reference(r) => self.check(&r.expr),
            Expr::Let(l) => self.check(&l.expr),
            Expr::Binary(b) if matches!(b.op, BinOp::And(_) | BinOp::Or(_)) => {
                // Both sides, so each notes its helpers.
                let left = self.check(&b.left);
                let right = self.check(&b.right);
                left && right
            }
            Expr::MethodCall(m)
                if m.args.is_empty()
                    && matches!(
                        m.method.to_string().as_str(),
                        "is_some" | "is_none" | "is_ok" | "is_err"
                    ) =>
            {
                self.check(&m.receiver)
            }
            Expr::Call(call) => {
                if primitive(self.file, call) {
                    return true;
                }
                if let Expr::Path(p) = &*call.func
                    && let Some(name) = last_ident(&p.path)
                    && self.world.backed.contains(&name)
                {
                    self.relied.insert(name);
                    return true;
                }
                false
            }
            Expr::MethodCall(m) => {
                let name = m.method.to_string();
                if self.world.backed.contains(&name) {
                    self.relied.insert(name);
                    return true;
                }
                false
            }
            Expr::Path(p) if p.path.segments.len() == 1 => {
                let name = p.path.segments[0].ident.to_string();
                let helpers = self.bound.iter().rev().find_map(|b| b.get(&name)).cloned();
                helpers.is_some_and(|h| {
                    self.relied.extend(h);
                    true
                })
            }
            _ => false,
        }
    }

    /// A helper's answer `tail` (review round 2): "run" (`true`, `Some`,
    /// `Ok`), decided by the facility, or a block, `if` or `match` whose
    /// every branch answers so.
    fn check_tail(&mut self, tail: &syn::Expr) {
        use syn::Expr;
        match tail {
            Expr::If(e) => {
                self.block_tail(&e.then_branch);
                if let Some((_, other)) = &e.else_branch {
                    self.check_tail(other);
                }
            }
            Expr::Match(m) => {
                for arm in &m.arms {
                    self.check_tail(&arm.body);
                }
            }
            Expr::Block(b) => self.block_tail(&b.block),
            Expr::Unsafe(b) => self.block_tail(&b.block),
            Expr::Paren(p) => self.check_tail(&p.expr),
            Expr::Return(_) => {}
            e if is_positive(e) => {}
            e => {
                let line = e.span().start().line;
                if !self.check(e) && !self.file.marked(line) {
                    self.bad.push(format!(
                        "{}:{line}: skip helper `{}`: its answer is no facility check",
                        self.file.name, self.fn_name
                    ));
                }
            }
        }
    }

    fn block_tail(&mut self, block: &syn::Block) {
        if let Some(syn::Stmt::Expr(tail, None)) = block.stmts.last() {
            self.check_tail(tail);
        }
    }

    fn in_loop(&mut self, label: Option<&syn::Label>, f: impl FnOnce(&mut Self)) {
        let asserted_after = self.after.iter().any(|a| *a);
        self.loops
            .push((label.map(|l| l.name.ident.to_string()), asserted_after));
        f(self);
        self.loops.pop();
    }

    fn exit(&mut self, span: Span, what: &str) {
        let line = span.start().line;
        if self.guards.last().copied().unwrap_or(false) || self.file.marked(line) {
            return;
        }
        let kind = match self.role {
            Role::Test => "test",
            Role::Helper => "skip helper",
        };
        self.bad.push(format!(
            "{}:{line}: {kind} `{}`: {what} that no facility check guards",
            self.file.name, self.fn_name
        ));
    }

    fn with_guard(&mut self, ok: bool, f: impl FnOnce(&mut Self)) {
        self.guards.push(ok);
        f(self);
        self.guards.pop();
    }
}

/// `Err(..)`, or `Err(..).into()` and the like: fails a test.
fn is_err(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Call(c) => {
            matches!(&*c.func, syn::Expr::Path(p) if last_ident(&p.path).as_deref() == Some("Err"))
        }
        syn::Expr::MethodCall(m) => is_err(&m.receiver),
        _ => false,
    }
}

/// `true`, `Some(..)`, `Ok(..)`: a helper's "run".
fn is_positive(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Lit(l) => matches!(&l.lit, syn::Lit::Bool(b) if b.value),
        syn::Expr::Call(c) => matches!(&*c.func, syn::Expr::Path(p)
            if matches!(last_ident(&p.path).as_deref(), Some("Some" | "Ok"))),
        syn::Expr::Paren(p) => is_positive(&p.expr),
        _ => false,
    }
}

impl<'ast> Visit<'ast> for Walk<'_> {
    fn visit_block(&mut self, block: &'ast syn::Block) {
        self.bound.push(BTreeMap::new());
        // Whether an assertion follows each statement in this block.
        let mut follows = vec![false; block.stmts.len()];
        for i in (0..block.stmts.len().saturating_sub(1)).rev() {
            follows[i] = follows[i + 1] || asserts(&block.stmts[i + 1]);
        }
        for (i, stmt) in block.stmts.iter().enumerate() {
            self.after.push(follows[i]);
            self.visit_stmt(stmt);
            self.after.pop();
            if let syn::Stmt::Local(local) = stmt
                && let Some(init) = &local.init
                && init.diverge.is_none()
            {
                // The helpers a binding relies on count only where an exit
                // reads the name.
                let before = std::mem::take(&mut self.relied);
                let decided = self.check(&init.expr);
                let helpers = std::mem::replace(&mut self.relied, before);
                if decided {
                    let mut names = Idents::default();
                    names.visit_pat(&local.pat);
                    let bound = self.bound.last_mut().expect("a block");
                    for name in names.0 {
                        bound.insert(name, helpers.clone());
                    }
                }
            }
        }
        self.bound.pop();
    }
    fn visit_expr_if(&mut self, e: &'ast syn::ExprIf) {
        self.visit_expr(&e.cond);
        let ok = self.check(&e.cond);
        self.with_guard(ok, |w| {
            w.visit_block(&e.then_branch);
            if let Some((_, other)) = &e.else_branch {
                w.visit_expr(other);
            }
        });
    }
    fn visit_local(&mut self, local: &'ast syn::Local) {
        let Some(init) = &local.init else {
            return;
        };
        self.visit_expr(&init.expr);
        if let Some((_, diverge)) = &init.diverge {
            let ok = self.check(&init.expr);
            self.with_guard(ok, |w| w.visit_expr(diverge));
        }
    }
    fn visit_expr_match(&mut self, e: &'ast syn::ExprMatch) {
        self.visit_expr(&e.expr);
        let scrutinee = self.check(&e.expr);
        for arm in &e.arms {
            let guard = arm.guard.as_ref().is_some_and(|(_, g)| self.check(g));
            self.with_guard(scrutinee || guard, |w| w.visit_expr(&arm.body));
        }
    }
    fn visit_expr_return(&mut self, e: &'ast syn::ExprReturn) {
        if let Some(value) = &e.expr {
            self.visit_expr(value);
        }
        match (self.role, e.expr.as_deref()) {
            (Role::Test, Some(v)) if is_err(v) => {}
            (Role::Test, _) => self.exit(e.return_token.span, "a return"),
            (Role::Helper, Some(v)) if is_positive(v) => {}
            (Role::Helper, Some(_)) => self.exit(e.return_token.span, "a \"do not run\" return"),
            (Role::Helper, None) => {}
        }
    }
    fn visit_expr_try(&mut self, e: &'ast syn::ExprTry) {
        self.visit_expr(&e.expr);
        if self.role == Role::Helper {
            let ok = self.check(&e.expr);
            self.with_guard(ok, |w| w.exit(e.question_token.span, "a `?`"));
        }
    }
    fn visit_expr_call(&mut self, e: &'ast syn::ExprCall) {
        visit::visit_expr_call(self, e);
        if self.role == Role::Test
            && let syn::Expr::Path(p) = &*e.func
        {
            let segs: Vec<String> = p
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            if segs.ends_with(&["process".to_owned(), "exit".to_owned()]) {
                self.exit(e.span(), "a `process::exit`");
            }
        }
    }
    fn visit_expr_loop(&mut self, e: &'ast syn::ExprLoop) {
        self.in_loop(e.label.as_ref(), |w| w.visit_block(&e.body));
    }
    fn visit_expr_while(&mut self, e: &'ast syn::ExprWhile) {
        self.visit_expr(&e.cond);
        self.in_loop(e.label.as_ref(), |w| w.visit_block(&e.body));
    }
    fn visit_expr_for_loop(&mut self, e: &'ast syn::ExprForLoop) {
        self.visit_expr(&e.expr);
        self.in_loop(e.label.as_ref(), |w| w.visit_block(&e.body));
    }
    /// Review round 2: a `break` out of a loop that no assertion follows
    /// ends what the test checks, as a `return` would.
    fn visit_expr_break(&mut self, e: &'ast syn::ExprBreak) {
        if let Some(value) = &e.expr {
            self.visit_expr(value);
        }
        if self.role != Role::Test {
            return;
        }
        let target = match &e.label {
            Some(l) => {
                let name = l.ident.to_string();
                self.loops
                    .iter()
                    .rev()
                    .find(|(label, _)| label.as_deref() == Some(name.as_str()))
            }
            None => self.loops.last(),
        };
        if target.is_some_and(|(_, asserted_after)| !asserted_after) {
            self.exit(
                e.break_token.span,
                "a `break` with no assertion after its loop",
            );
        }
    }
    /// Review round 4: an exit inside a macro's body is seen as in code.
    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        visit_macro_body(self, m);
    }
    // An exit there leaves the closure or the item, not the test.
    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}
    fn visit_expr_async(&mut self, _: &'ast syn::ExprAsync) {}
    fn visit_item(&mut self, _: &'ast syn::Item) {}
    // A loop's own `break`/`continue` inside a nested loop of a closure is
    // still the test's; loops are walked as they are.
}

/// Whether `stmt` holds an assertion (an `assert*!`, a snapshot, `panic!`).
fn asserts(stmt: &syn::Stmt) -> bool {
    #[derive(Default)]
    struct Find(bool);
    impl<'ast> Visit<'ast> for Find {
        fn visit_macro(&mut self, m: &'ast syn::Macro) {
            let name = last_ident(&m.path).unwrap_or_default();
            if name.starts_with("assert") || name.contains("snapshot") || name == "panic" {
                self.0 = true;
            }
        }
    }
    let mut f = Find::default();
    f.visit_stmt(stmt);
    f.0
}

#[derive(Default)]
struct Idents(HashSet<String>);

impl<'ast> Visit<'ast> for Idents {
    fn visit_pat_ident(&mut self, p: &'ast syn::PatIdent) {
        self.0.insert(p.ident.to_string());
        visit::visit_pat_ident(self, p);
    }
}

/// Prints in test code whose text reports a skip.
struct Prints<'a> {
    file: &'a File,
    bad: Vec<String>,
}

impl<'ast> Visit<'ast> for Prints<'_> {
    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        let name = last_ident(&m.path).unwrap_or_default();
        if matches!(name.as_str(), "println" | "print" | "eprintln" | "eprint") {
            let text = m.tokens.to_string().to_ascii_lowercase();
            let line = m.path.span().start().line;
            if SKIP_WORDS.iter().any(|w| text.contains(w)) && !self.file.marked(line) {
                self.bad.push(format!(
                    "{}:{line}: a print that reports a skip: {name}!({})",
                    self.file.name, m.tokens
                ));
            }
        }
        visit::visit_macro(self, m);
    }
}

// ---- raw host probes (review round 3) ----------------------------------------------

/// Environment variables that describe the host, not the test.
const HOST_VARS: [&str; 7] = [
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "NEXTEST",
    "CI",
    "GITHUB_ACTIONS",
    "SUDO_USER",
    "XDG_RUNTIME_DIR",
];

/// The roots of the host's file system (review round 5). A string literal
/// in test code that is one of them or starts with one and `/` names a
/// place on this machine, whatever the code does with it.
/// `/tmp` is left out on purpose: it exists on every host, so it cannot
/// decide a skip, and tests use it widely as fake path data.
const HOST_ROOTS: [&str; 21] = [
    "/usr", "/bin", "/sbin", "/etc", "/opt", "/var", "/lib", "/lib64", "/lib32", "/home", "/nix",
    "/snap", "/run", "/root", "/boot", "/srv", "/mnt", "/media", "/sys", "/proc", "/dev",
];

/// Under `/proc`, what a test reads of its own processes: the list, a pid
/// built by `format!` (`/proc/{pid}/..`), its own descriptors and threads,
/// and the socket tables it reads to find its own listeners.
fn own_process_path(lit: &str) -> bool {
    // `/dev/null` is a sink every host has, not a probe (review round 6).
    lit == "/dev/null"
        || lit == "/proc"
        || lit == "/proc/self/stat"
        || ["/proc/{", "/proc/self/fd", "/proc/self/task", "/proc/net/"]
            .iter()
            .any(|p| lit.starts_with(p))
}

/// Whether `lit` names a place on the host.
fn host_path(lit: &str) -> bool {
    HOST_ROOTS.iter().any(|r| {
        lit == *r
            || lit
                .strip_prefix(r)
                .is_some_and(|rest| rest.starts_with('/'))
    }) && !own_process_path(lit)
}

// ---- macro bodies (review round 4) ---------------------------------------------------

/// What a macro's body parses as: expressions or statements.
enum Part {
    Expr(Box<syn::Expr>),
    Stmt(Box<syn::Stmt>),
}

/// The body of macro `m` as Rust, so every visitor sees inside it as it sees
/// ordinary code: comma-separated expressions (`vec!`, `assert_eq!`,
/// `format!`, most user macros), else one expression, else statements
/// (block-like macros), else each top-level comma-separated fragment that
/// parses as an expression, or whose part after a top-level `if` does (a
/// `matches!` pattern with a guard). A body none of these read is not seen
/// (the module docs list it as not covered).
fn macro_body(m: &syn::Macro) -> Vec<Part> {
    use syn::parse::Parser as _;
    use syn::punctuated::Punctuated;
    let tokens = m.tokens.clone();
    if let Ok(list) =
        Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated.parse2(tokens.clone())
    {
        return list.into_iter().map(|e| Part::Expr(Box::new(e))).collect();
    }
    if let Ok(e) = syn::parse2::<syn::Expr>(tokens.clone()) {
        return vec![Part::Expr(Box::new(e))];
    }
    if let Ok(stmts) = syn::Block::parse_within.parse2(tokens.clone()) {
        return stmts.into_iter().map(|s| Part::Stmt(Box::new(s))).collect();
    }
    let mut parts = Vec::new();
    let mut fragment: Vec<proc_macro2::TokenTree> = Vec::new();
    let mut flush = |fragment: &mut Vec<proc_macro2::TokenTree>| {
        let whole: proc_macro2::TokenStream = fragment.iter().cloned().collect();
        if let Ok(e) = syn::parse2::<syn::Expr>(whole) {
            parts.push(Part::Expr(Box::new(e)));
        } else if let Some(at) = fragment
            .iter()
            .position(|t| matches!(t, proc_macro2::TokenTree::Ident(i) if i == "if"))
        {
            let guard: proc_macro2::TokenStream = fragment[at + 1..].iter().cloned().collect();
            if let Ok(e) = syn::parse2::<syn::Expr>(guard) {
                parts.push(Part::Expr(Box::new(e)));
            }
        }
        fragment.clear();
    };
    for tree in tokens {
        if matches!(&tree, proc_macro2::TokenTree::Punct(p) if p.as_char() == ',') {
            flush(&mut fragment);
        } else {
            fragment.push(tree);
        }
    }
    flush(&mut fragment);
    parts
}

/// Walks the body of `m` with `v`, as ordinary code.
fn visit_macro_body<V: for<'x> Visit<'x>>(v: &mut V, m: &syn::Macro) {
    for part in macro_body(m) {
        match &part {
            Part::Expr(e) => v.visit_expr(e),
            Part::Stmt(s) => v.visit_stmt(s),
        }
    }
}

/// The program of the `Command::new(..)` in a method chain, as tokens.
fn command_program(mut expr: &syn::Expr) -> Option<String> {
    loop {
        match expr {
            syn::Expr::MethodCall(m) => expr = &m.receiver,
            syn::Expr::Call(c) => {
                let syn::Expr::Path(p) = &*c.func else {
                    return None;
                };
                let segs: Vec<String> = p
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect();
                return segs
                    .ends_with(&["Command".to_owned(), "new".to_owned()])
                    .then(|| c.args.to_token_stream().to_string());
            }
            syn::Expr::Paren(p) => expr = &p.expr,
            syn::Expr::Reference(r) => expr = &r.expr,
            _ => return None,
        }
    }
}

/// Programs that are the product or this test binary, not the host's.
fn product(program: &str) -> bool {
    [
        "CARGO_BIN_EXE",
        "test_binary",
        "current_exe",
        "teapot_bin",
        "exe",
    ]
    .iter()
    .any(|p| program.contains(p))
}

/// Methods that read a fallible result without failing on its error.
const INSPECT: [&str; 11] = [
    "is_ok",
    "is_err",
    "is_ok_and",
    "is_err_and",
    "ok",
    "map_or",
    "map_or_else",
    "unwrap_or",
    "unwrap_or_else",
    "unwrap_or_default",
    "map_err",
];

struct Probes<'a> {
    file: &'a File,
    fn_name: String,
    bad: Vec<String>,
}

impl Probes<'_> {
    fn found(&mut self, span: Span, what: &str) {
        let line = span.start().line;
        if !self.file.marked(line) {
            self.bad.push(format!(
                "{}:{line}: `{}`: a raw host probe ({what}); use a Facility probe or mark it \
                 `{ALLOW} <reason>`",
                self.file.name, self.fn_name
            ));
        }
    }

    /// `expr` asks the host whether something is there, when its result is
    /// read without failing: a program run, an IPv6 bind.
    fn fallible_probe(expr: &syn::Expr) -> Option<&'static str> {
        match expr {
            syn::Expr::MethodCall(m)
                if matches!(m.method.to_string().as_str(), "status" | "output" | "spawn") =>
            {
                let program = command_program(&m.receiver)?;
                (!product(&program)).then_some("a program run to see whether it starts")
            }
            syn::Expr::Call(c) => {
                let syn::Expr::Path(p) = &*c.func else {
                    return None;
                };
                let name = last_ident(&p.path)?;
                let args = c.args.to_token_stream().to_string();
                match name.as_str() {
                    "bind" | "try_on" if args.contains("::1") || args.contains("Ipv6Addr") => {
                        Some("an IPv6 bind to see whether it works")
                    }
                    _ => None,
                }
            }
            syn::Expr::Paren(p) => Self::fallible_probe(&p.expr),
            _ => None,
        }
    }

    fn scrutinee(&mut self, expr: &syn::Expr) {
        if let Some(what) = Self::fallible_probe(expr) {
            self.found(expr.span(), what);
        }
    }
}

impl<'ast> Visit<'ast> for Probes<'_> {
    /// Review round 4: probes inside a macro's body (`assert!`, `matches!`,
    /// a user macro) are seen as in code.
    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        visit_macro_body(self, m);
    }
    fn visit_local(&mut self, local: &'ast syn::Local) {
        if let Some(init) = &local.init
            && init.diverge.is_some()
        {
            self.scrutinee(&init.expr);
        }
        visit::visit_local(self, local);
    }
    fn visit_expr_match(&mut self, e: &'ast syn::ExprMatch) {
        self.scrutinee(&e.expr);
        visit::visit_expr_match(self, e);
    }
    fn visit_expr_let(&mut self, e: &'ast syn::ExprLet) {
        self.scrutinee(&e.expr);
        visit::visit_expr_let(self, e);
    }
    fn visit_expr_method_call(&mut self, m: &'ast syn::ExprMethodCall) {
        let method = m.method.to_string();
        if INSPECT.contains(&method.as_str())
            && let Some(what) = Self::fallible_probe(&m.receiver)
        {
            self.found(m.method.span(), what);
        }
        visit::visit_expr_method_call(self, m);
    }
    fn visit_expr_call(&mut self, c: &'ast syn::ExprCall) {
        if let syn::Expr::Path(p) = &*c.func
            && let Some(name) = last_ident(&p.path)
        {
            match name.as_str() {
                "which" => self.found(c.span(), "a lookup in PATH"),
                "getuid" | "geteuid" => self.found(c.span(), "the user id"),
                "var" | "var_os" => {
                    let arg = c.args.to_token_stream().to_string();
                    if HOST_VARS.iter().any(|v| arg == format!("\"{v}\"")) {
                        self.found(c.span(), "an environment variable of the host");
                    }
                }
                _ => {}
            }
        }
        visit::visit_expr_call(self, c);
    }
}

/// Review round 5: every string literal in the test code of a file that names
/// a place on the host ([`host_path`]), wherever it is and whatever is done
/// with it: in code, a const or static, an attribute, or a macro's tokens
/// (read as tokens, so a body that does not parse as Rust is seen too).
struct Literals<'a> {
    file: &'a File,
    /// The whole file is test code.
    whole: bool,
    /// Inside a test function or a `cfg(..test..)` item.
    depth: usize,
    bad: Vec<String>,
}

impl Literals<'_> {
    fn check(&mut self, text: &str, span: Span) {
        if !(self.whole || self.depth > 0) || !host_path(text) {
            return;
        }
        let line = span.start().line;
        if !self.file.marked(line) {
            self.bad.push(format!(
                "{}:{line}: a raw host probe (a host path literal {text:?}); use a Facility \
                 probe or mark it `{ALLOW} <reason>`",
                self.file.name
            ));
        }
    }

    fn tokens(&mut self, tokens: proc_macro2::TokenStream) {
        for tree in tokens {
            match tree {
                proc_macro2::TokenTree::Literal(l) => {
                    if let Ok(s) = syn::parse_str::<syn::LitStr>(&l.to_string()) {
                        self.check(&s.value(), l.span());
                    }
                }
                proc_macro2::TokenTree::Group(g) => self.tokens(g.stream()),
                _ => {}
            }
        }
    }

    fn scoped(&mut self, test: bool, f: impl FnOnce(&mut Self)) {
        self.depth += usize::from(test);
        f(self);
        self.depth -= usize::from(test);
    }
}

impl<'ast> Visit<'ast> for Literals<'_> {
    fn visit_lit_str(&mut self, l: &'ast syn::LitStr) {
        self.check(&l.value(), l.span());
    }
    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        self.tokens(m.tokens.clone());
    }
    fn visit_item_mod(&mut self, i: &'ast syn::ItemMod) {
        self.scoped(cfg_test(&i.attrs), |v| visit::visit_item_mod(v, i));
    }
    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        self.scoped(cfg_test(&i.attrs), |v| visit::visit_item_impl(v, i));
    }
    fn visit_item_fn(&mut self, i: &'ast syn::ItemFn) {
        let test = cfg_test(&i.attrs) || is_test(&i.attrs);
        self.scoped(test, |v| visit::visit_item_fn(v, i));
    }
    fn visit_impl_item_fn(&mut self, i: &'ast syn::ImplItemFn) {
        let test = cfg_test(&i.attrs) || is_test(&i.attrs);
        self.scoped(test, |v| visit::visit_impl_item_fn(v, i));
    }
    fn visit_item_const(&mut self, i: &'ast syn::ItemConst) {
        self.scoped(cfg_test(&i.attrs), |v| visit::visit_item_const(v, i));
    }
    fn visit_item_static(&mut self, i: &'ast syn::ItemStatic) {
        self.scoped(cfg_test(&i.attrs), |v| visit::visit_item_static(v, i));
    }
}

/// Every finding over `files` (name, text).
fn analyse(sources: &[(String, String)]) -> Vec<String> {
    let mut bad = Vec::new();
    let mut files = Vec::new();
    for (name, text) in sources {
        match File::parse(name, text) {
            Ok(f) => files.push(f),
            Err(e) => bad.push(e),
        }
    }
    let world = World {
        backed: backed_names(&files),
    };
    // Every definition of each name, for the helper check.
    let mut defs_by_name: BTreeMap<String, Vec<(usize, Def)>> = BTreeMap::new();
    let mut relied: BTreeSet<String> = BTreeSet::new();
    for (i, file) in files.iter().enumerate() {
        let mut d = Defs::default();
        d.visit_file(&file.ast);
        let whole = file.name.contains("tests/") || file.name.contains("teapot-test-support/src/");
        let facility = file.name.ends_with("teapot-test-support/src/facility.rs");
        // This file states the rule: its roots and snippets are the rule.
        let guard = file
            .name
            .ends_with("teapot-test-support/tests/skip_guard.rs");
        if !facility && !guard {
            let mut lits = Literals {
                file,
                whole,
                depth: 0,
                bad: Vec::new(),
            };
            lits.visit_file(&file.ast);
            bad.extend(lits.bad);
        }
        for def in d.fns {
            if (whole || def.in_test_code) && !facility {
                let mut p = Prints {
                    file,
                    bad: Vec::new(),
                };
                p.visit_block(&def.block);
                bad.extend(p.bad);
                let mut probes = Probes {
                    file,
                    fn_name: def.name.clone(),
                    bad: Vec::new(),
                };
                probes.visit_block(&def.block);
                bad.extend(probes.bad);
            }
            if is_test(&def.attrs) {
                let mut w = Walk {
                    file,
                    world: &world,
                    role: Role::Test,
                    fn_name: def.name.clone(),
                    guards: Vec::new(),
                    bound: Vec::new(),
                    relied: BTreeSet::new(),
                    after: Vec::new(),
                    loops: Vec::new(),
                    bad: Vec::new(),
                };
                w.visit_block(&def.block);
                relied.extend(w.relied);
                bad.extend(w.bad);
            }
            defs_by_name
                .entry(def.name.clone())
                .or_default()
                .push((i, def));
        }
    }
    // The helpers the tests relied on, and the ones they rely on in turn.
    let mut done: BTreeSet<String> = BTreeSet::new();
    while let Some(name) = relied.iter().find(|n| !done.contains(*n)).cloned() {
        done.insert(name.clone());
        for (i, def) in defs_by_name.get(&name).map_or(&[][..], Vec::as_slice) {
            let file = &files[*i];
            let mut w = Walk {
                file,
                world: &world,
                role: Role::Helper,
                fn_name: name.clone(),
                guards: Vec::new(),
                bound: Vec::new(),
                relied: BTreeSet::new(),
                after: Vec::new(),
                loops: Vec::new(),
                bad: Vec::new(),
            };
            w.visit_block(&def.block);
            // Every answer: "run" or decided by the facility.
            w.block_tail(&def.block);
            relied.extend(w.relied);
            bad.extend(w.bad);
        }
    }
    bad
}

#[test]
fn no_test_skips_by_hand() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut paths = Vec::new();
    sources(&crates, &mut paths);
    assert!(paths.len() > 500, "the guard found {} sources", paths.len());
    let all: Vec<(String, String)> = paths
        .iter()
        .map(|p| {
            let shown = p.strip_prefix(&crates).unwrap_or(p).display().to_string();
            (shown, fs::read_to_string(p).expect("read"))
        })
        .collect();
    let bad = analyse(&all);
    assert!(
        bad.is_empty(),
        "a test skips by hand; use teapot_test_support::facility::{{has, needs}} \
         (it skips locally and fails under TEAPOT_REQUIRE_ALL_TESTS=1), or mark an \
         exit that is no skip of the host with `{ALLOW} <reason>`:\n{}",
        bad.join("\n")
    );
}

// ---- the guard's own cases ---------------------------------------------------------

const HEAD: &str = "use teapot_test_support::facility::{Facility, has, needs, find};\n\
                    use std::path::Path;\nuse std::process::Command;\n";

fn findings(body: &str) -> Vec<String> {
    analyse(&[("crates/x/tests/case.rs".to_owned(), format!("{HEAD}{body}"))])
}

/// The reviewer's case and each spelling of the class (th-3dsd0g).
#[test]
fn the_guard_catches_every_hand_skip() {
    let caught = [
        // The review's reproducer.
        "#[test] fn t() { if !std::path::Path::new(\"/usr/sbin/sshd\").exists() { return; } assert!(true); }",
        // let-else.
        "#[test] fn t() { let Some(p) = which(\"sshd\") else { return; }; assert!(p); }",
        // A match arm.
        "#[test] fn t() { match Command::new(\"bash\").status() { Ok(_) => {}, Err(_) => return } }",
        // return Ok(()) in a test that returns a Result.
        "#[test] fn t() -> Result<(), String> { if !Path::new(\"/usr/bin/node\").exists() { return Ok(()); } Ok(()) }",
        // Nested blocks.
        "#[test] fn t() { { loop { if Path::new(\"x\").exists() { { return; } } } } }",
        // A `-> bool` helper with no facility in it.
        "fn sshd_ok() -> bool { Path::new(\"/usr/sbin/sshd\").exists() }\n#[test] fn t() { if !sshd_ok() { return; } }",
        // A helper that calls the facility for something else and answers a raw probe.
        "fn sshd_ok() -> bool { let _ = has(Facility::Curl); Path::new(\"/usr/sbin/sshd\").exists() }\n#[test] fn t() { if !sshd_ok() { return; } }",
        // A helper whose `?` leaves on a raw probe.
        "fn pty() -> Option<u8> { let _ = has(Facility::Curl); let p = which(\"script\")?; Some(p) }\n#[test] fn t() { let Some(p) = pty() else { return; }; }",
        // A helper that says "do not run" on a raw probe.
        "fn ok() -> bool { has(Facility::Curl); if Path::new(\"x\").exists() { return false; } true }\n#[test] fn t() { if !ok() { return; } }",
        // An unrelated facility call just before the raw probe.
        "#[test] fn t() { let _ = has(Facility::Curl); if !Path::new(\"/usr/sbin/sshd\").exists() { return; } }",
        "#[test] fn t() { let ok = has(Facility::Curl); if !Path::new(\"/usr/sbin/sshd\").exists() { return; } }",
        // A loop that leaves out a case and says so.
        "#[test] fn t() { for c in [\"bash\", \"zsh\"] { if Command::new(c).status().is_err() { eprintln!(\"{c} not installed\"); continue; } } }",
        "#[test] fn t() { if Path::new(\"x\").exists() { std::process::exit(0); } }",
        // Another test attribute, and a test in a module of a src file.
        "#[tokio::test] async fn t() { if !Path::new(\"x\").exists() { return; } }",
        "#[cfg(all(test, unix))] mod m { #[test] fn t() { if !Path::new(\"x\").exists() { return; } } }",
        // A local function named like the facility is a helper, not the facility.
        "fn has(_: Facility) -> bool { Path::new(\"x\").exists() }\n#[test] fn t() { if !has(Facility::Sshd) { return; } }",
        // Review round 2 (a): a `break` out of a loop that no assertion follows.
        "#[test] fn ssh_security_check() { for _ in 0..1 { if !std::path::Path::new(\"/usr/sbin/sshd\").exists() { break; } assert!(true); } }",
        "#[test] fn t() { 'outer: for a in [1] { for b in [2] { if !Path::new(\"x\").exists() { break 'outer; } assert!(b > a); } assert!(true); } }",
        "#[test] fn t() { loop { if !Path::new(\"x\").exists() { break; } check(); } done(); }",
        // Review round 2 (b): a facility call that does not decide the exit.
        "#[test] fn t() { if !teapot_test_support::facility::has(Facility::Curl) || !Path::new(\"/usr/sbin/sshd\").exists() { return; } }",
        "#[test] fn t() { if has(Facility::Curl) && Path::new(\"x\").exists() { return; } }",
        "#[test] fn t() { let Some(p) = needs(Facility::Curl, Ok(1)).and(which(\"sshd\")) else { return; }; }",
        "#[test] fn t() { let ok = has(Facility::Curl) && Path::new(\"x\").exists(); if !ok { return; } }",
        // Review round 2 (c): a helper whose conditional answer is a raw probe.
        "fn sshd_ok() -> bool { if teapot_test_support::facility::has(Facility::Curl) { Path::new(\"/usr/sbin/sshd\").exists() } else { true } }\n#[test] fn t() { if !sshd_ok() { return; } }",
        "fn sshd_ok() -> bool { match has(Facility::Curl) { true => Path::new(\"x\").exists(), false => true } }\n#[test] fn t() { if !sshd_ok() { return; } }",
        "fn sshd_ok() -> bool { { if has(Facility::Curl) { true } else { which(\"sshd\").is_some() } } }\n#[test] fn t() { if !sshd_ok() { return; } }",
        // A print that reports a skipped case, with no exit.
        "#[test] fn t() { match probe() { Ok(v) => assert!(v), Err(why) => eprintln!(\"node unavailable: {why}\") } }",
        "#[test] fn t() { if !ok() { println!(\"SKIPPED t\"); } }",
    ];
    for body in caught {
        assert!(!findings(body).is_empty(), "not caught:\n{body}");
    }
}

#[test]
fn the_guard_spares_the_facility_check() {
    let spared = [
        "#[test] fn t() { if !has(Facility::Curl) { return; } }",
        "#[test] fn t() { let Some(s) = needs(Facility::Sshd, start()) else { return; }; }",
        "#[test] fn t() { let Some(p) = teapot_test_support::facility::find(Facility::Pty) else { return; }; }",
        "#[test] fn t() { let ok = has(Facility::Curl); if !ok { return; } }",
        "#[test] fn t() { if has(Facility::Curl) { run(); } else { return; } }",
        "#[test] fn t() { match needs(Facility::Node, probe()) { Some(v) => run(v), None => return } }",
        "#[test] fn t() { for (n, f) in SHELLS { if !has(f) { continue; } } }",
        // A backed helper with guarded exits.
        "fn pty_here() -> Option<u8> { let p = find(Facility::Pty)?; Some(p) }\n#[test] fn t() { let Some(p) = pty_here() else { return; }; }",
        "fn lab_here() -> bool { needs(Facility::Chromium, chromium()).is_some() && has(Facility::PidNamespaces) }\n#[test] fn t() { if !lab_here() { return; } }",
        // A helper whose result goes into needs: its failure is the reason.
        "fn start() -> Result<u8, String> { let l = bind()?; Ok(l) }\n#[test] fn t() { let Some(s) = needs(Facility::Sshd, start()) else { return; }; }",
        // Marked exits, failures, closures.
        "#[test] fn t() { let Some(d) = std::env::var_os(\"ROLE\") else { return; }; // skip-guard: a role\n}",
        "#[test] fn t() {\n    // skip-guard: a role, run by its test\n    let Some(d) = std::env::var_os(\"ROLE\") else { return; };\n}",
        "#[test] fn t() -> Result<(), String> { if bad() { return Err(\"no\".into()); } let x = probe()?; Ok(()) }",
        "#[test] fn t() { let f = || { if Path::new(\"x\").exists() { return 1; } 2 }; assert_eq!(f(), 2); }",
        "#[test] fn t() { assert!(out.contains(\"skipped\"), \"{out}\"); }",
        "#[test] fn t() { loop { if done() { break; } } assert!(ok()); }",
        "#[test] fn t() { for x in xs() { if x > 3 { break; } } insta::assert_snapshot!(s()); }",
        "#[test] fn t() { if let None = needs(Facility::Node, probe()) { return; } }",
        "#[test] fn t() { if !lab_here() || needs(Facility::Playpen, playpen()).is_none() { return; } }\nfn lab_here() -> bool { has(Facility::PidNamespaces) }",
        "fn pick() -> bool { if has(Facility::Curl) { true } else { needs(Facility::Node, p()).is_some() } }\n#[test] fn t() { if !pick() { return; } }",
        "fn not_a_test() { if !Path::new(\"x\").exists() { return; } }",
    ];
    for body in spared {
        let found = findings(body);
        assert!(found.is_empty(), "{body}\n{found:?}");
    }
}

/// Review round 3: the raw probe itself is the finding, whatever control
/// flow turns it into a skip. Each case must be caught by the probe rule.
#[test]
fn the_guard_forbids_every_raw_host_probe() {
    let caught = [
        // The round-3 reproducer: a raw answer under an unrelated facility.
        "fn sshd_ok() -> bool { if has(Facility::Curl) { return Path::new(\"/usr/sbin/sshd\").exists(); } true }\n#[test] fn t() { if !sshd_ok() { return; } assert!(false); }",
        // The round-3 control-flow forms.
        "#[test] fn t() { if Path::new(\"/usr/sbin/sshd\").exists() { assert!(false); } }",
        "#[test] fn t() { for _ in 0..1 { if !Path::new(\"/usr/sbin/sshd\").exists() { continue; } assert!(false); } }",
        "#[test] fn t() { for _ in 0..1 { if !Path::new(\"/usr/sbin/sshd\").exists() { break; } assert!(false); } assert!(true); }",
        "#[test] fn t() { match has(Facility::Curl) { true if !Path::new(\"/usr/sbin/sshd\").exists() => return, _ => {} } assert!(false); }",
        // In a closure.
        "#[test] fn t() { let ok = || Path::new(\"/usr/sbin/sshd\").exists(); if ok() { assert!(false); } }",
        // Through a struct field, a const, a static and a format.
        "struct H { p: &'static str }\n#[test] fn t() { let h = H { p: \"/usr/sbin/sshd\" }; if Path::new(h.p).exists() { assert!(false); } }",
        "const SSHD: &str = \"/usr/sbin/sshd\";\n#[test] fn t() { if Path::new(SSHD).is_file() { assert!(false); } }",
        "static SSHD: &str = \"/usr/sbin/sshd\";\nfn ok() -> bool { std::path::PathBuf::from(SSHD).try_exists().unwrap_or(false) }\n#[test] fn t() { if ok() { assert!(false); } }",
        "#[test] fn t() { if Path::new(&format!(\"/usr/{}\", \"sbin/sshd\")).exists() { assert!(false); } }",
        // A list of places searched.
        "#[test] fn t() { let s = [\"/usr/sbin/sshd\", \"/usr/bin/sshd\"].into_iter().find(|p| Path::new(p).exists()); if s.is_some() { assert!(false); } }",
        "#[test] fn t() { for p in [\"/usr/sbin/sshd\"] { if Path::new(p).is_dir() { assert!(false); } } }",
        // The other probes of the host.
        "#[test] fn t() { if which(\"sshd\").is_some() { assert!(false); } }",
        "#[test] fn t() { if Command::new(\"sshd\").arg(\"-V\").status().is_ok() { assert!(false); } }",
        "#[test] fn t() { match Command::new(\"bash\").output() { Ok(_) => assert!(false), Err(_) => {} } }",
        "#[test] fn t() { if let Ok(_) = Command::new(\"unshare\").args([\"-Urn\", \"true\"]).status() { assert!(false); } }",
        "#[test] fn t() { let Ok(_) = std::net::TcpListener::bind(\"[::1]:0\") else { return; }; assert!(false); }",
        "#[test] fn t() { if std::env::var_os(\"DISPLAY\").is_some() { assert!(false); } }",
        "#[test] fn t() { if rustix::process::getuid().is_root() { return; } assert!(false); }",
        "#[test] fn t() { if std::fs::metadata(\"/usr/sbin/sshd\").is_ok() { assert!(false); } }",
        "#[test] fn t() { if std::fs::read_to_string(\"/proc/self/status\").is_ok() { assert!(false); } }",
        // Review round 4: inside macro bodies.
        "#[test] fn t() { for p in vec![\"/usr/sbin/sshd\"] { if Path::new(p).exists() { assert!(false); } } }",
        "#[test] fn t() { let v = vec![\"/usr/sbin/sshd\"]; for p in &v { if Path::new(p).exists() { assert!(false); } } }",
        "#[test] fn t() { if vec![\"/usr/sbin/sshd\"].iter().any(|p| Path::new(p).exists()) { assert!(false); } }",
        "#[test] fn t() { if matches!([\"/usr/sbin/sshd\"].iter().find(|p| Path::new(p).exists()), Some(_)) { assert!(false); } }",
        "#[test] fn t() { let p = \"x\"; if matches!(p, _ if Path::new(\"/usr/sbin/sshd\").exists()) { assert!(false); } }",
        "#[test] fn t() { assert!(!Path::new(\"/usr/sbin/sshd\").exists() || check()); }",
        "#[test] fn t() { assert_eq!(Command::new(\"sshd\").status().is_ok(), true); }",
        "macro_rules! when { ($p:expr, $b:block) => { if std::path::Path::new($p).exists() $b } }\n#[test] fn t() { my_when!(\"/usr/sbin/sshd\", Path::new(\"/usr/sbin/sshd\").exists()); }",
        "#[test] fn t() { let s = format!(\"{}\", which(\"sshd\").is_some()); assert!(s.is_empty()); }",
        "#[test] fn t() { my_block! { let ok = Path::new(\"/usr/sbin/sshd\").exists(); } }",
    ];
    for body in caught {
        let found = findings(body);
        assert!(
            found.iter().any(|f| f.contains("a raw host probe")),
            "not caught by the probe rule:\n{body}\n{found:?}"
        );
    }
    let spared = [
        "#[test] fn t() { let dir = tempfile::tempdir().unwrap(); assert!(!dir.path().join(\"x\").exists()); }",
        "#[test] fn t() { let out = Command::new(env!(\"CARGO_BIN_EXE_teapot\")).output().expect(\"runs\"); assert!(out.status.success()); }",
        "#[test] fn t() { let gone = !Path::new(\"/proc\").join(pid.to_string()).exists(); assert!(gone); }",
        "#[test] fn t() { let s = std::fs::read_to_string(format!(\"/proc/{pid}/stat\")).unwrap_or_default(); assert!(s.is_empty()); }",
        "#[test] fn t() { let n = std::fs::read_dir(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/tests/corpus\")).map_or(0, Iterator::count); assert!(n > 0); }",
        "#[test] fn t() { let r = get(\"/hello\"); assert_eq!(r, \"/\"); }",
        "#[test] fn t() { let s = Command::new(\"sh\").arg(\"-c\").arg(\"true\").status().expect(\"sh\"); assert!(s.success()); }",
        "#[test] fn t() { let ok = Path::new(\"/etc/passwd\").exists(); // skip-guard: test data\n assert!(ok || !ok); }",
        "#[test] fn t() { let v = vec![spec(\"/a\"), spec(\"/b\")]; let dir = project(v); assert!(dir.join(\"x\").exists()); }",
        "#[test] fn t() { assert_eq!(get(\"/hello\"), \"/hello\"); assert!(dir.path().exists()); }",
    ];
    for body in spared {
        let found = findings(body);
        assert!(found.is_empty(), "{body}\n{found:?}");
    }
}

/// Review round 5: a host-path literal is a finding wherever it is and
/// whatever carries it; no collection or data flow hides it.
#[test]
fn the_guard_flags_every_host_path_literal() {
    let caught = [
        // The reviewer's forms.
        "#[test] fn t() { for p in Vec::from([\"/usr/sbin/sshd\"]) { if Path::new(p).exists() { assert!(false); } } }",
        "#[test] fn t() { for p in std::iter::once(\"/usr/sbin/sshd\") { if Path::new(p).exists() { assert!(false); } } }",
        // An array const, a static, a HashMap value, a struct field, a closure.
        "const PLACES: [&str; 2] = [\"/usr/sbin/sshd\", \"/usr/bin/sshd\"];\n#[test] fn t() { assert!(PLACES.len() == 2); }",
        "static SSHD: &str = \"/usr/sbin/sshd\";\n#[test] fn t() { assert!(!SSHD.is_empty()); }",
        "#[test] fn t() { let m: HashMap<&str, &str> = [(\"sshd\", \"/usr/sbin/sshd\")].into_iter().collect(); assert!(m.len() == 1); }",
        "struct H { p: &'static str }\n#[test] fn t() { let h = H { p: \"/usr/sbin/sshd\" }; assert!(!h.p.is_empty()); }",
        "#[test] fn t() { let f = || \"/usr/sbin/sshd\"; assert!(!f().is_empty()); }",
        // In macro bodies, parsed or not.
        "#[test] fn t() { my_check!(\"/usr/sbin/sshd\"); }",
        "#[test] fn t() { let v = json!({\"sshd\": \"/usr/sbin/sshd\"}); assert!(v.is_object()); }",
        "#[test] fn t() { assert!(Path::new(\"/etc/ssh/sshd_config\").is_file()); }",
        // Other roots, a bare root, and /proc outside the test's own.
        "#[test] fn t() { assert!(Path::new(\"/usr\").exists()); }",
        "#[test] fn t() { assert!(std::fs::read_to_string(\"/proc/sys/kernel/unprivileged_userns_clone\").is_ok()); }",
        "#[test] fn t() { assert!(std::fs::read_to_string(\"/proc/self/status\").is_ok()); }",
        "#[test] fn t() { assert!(Path::new(\"/opt/google/chrome\").exists()); }",
        // Review round 6: a device node decides a skip.
        "#[test] fn t() { if Path::new(\"/dev/ptmx\").exists() { assert!(true); } }",
        // A helper in a cfg(test) module of a src file.
        "#[cfg(test)] mod m { fn sshd() -> &'static str { \"/usr/sbin/sshd\" } }",
    ];
    for body in caught {
        let name = if body.starts_with("#[cfg(test)]") {
            "crates/x/src/lib.rs"
        } else {
            "crates/x/tests/case.rs"
        };
        let found = analyse(&[(name.to_owned(), format!("{HEAD}{body}"))]);
        assert!(
            found.iter().any(|f| f.contains("a host path literal")),
            "not caught by the literal rule:\n{body}\n{found:?}"
        );
    }
    let spared = [
        "#[test] fn t() { let dir = tempfile::tempdir().unwrap(); assert!(!dir.path().join(\"usr/x\").exists()); }",
        "#[test] fn t() { assert_eq!(get(\"/\"), get(\"/api/v1/users\")); }",
        "#[test] fn t() { let f = std::fs::File::open(\"/dev/null\").unwrap(); drop(f); }",
        "#[test] fn t() { let s = std::fs::read_to_string(format!(\"/proc/{pid}/stat\")).unwrap_or_default(); assert!(s.is_empty()); }",
        "#[test] fn t() { assert!(Path::new(\"/usrx\").to_str().is_some()); assert_eq!(route(\"/library\"), 1); }",
        "#[test] fn t() {\n    // skip-guard: test data: the file the server must never send\n    let real = std::fs::read_to_string(\"/etc/passwd\");\n    assert!(real.is_ok() || real.is_err());\n}",
        // Product code outside a test is not test code.
        "fn product() -> &'static str { \"/usr/share/teapot\" }",
    ];
    for body in spared {
        let name = if body.starts_with("fn product") {
            "crates/x/src/lib.rs"
        } else {
            "crates/x/tests/case.rs"
        };
        let found = analyse(&[(name.to_owned(), format!("{HEAD}{body}"))]);
        assert!(found.is_empty(), "{body}\n{found:?}");
    }
}
