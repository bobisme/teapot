//! The UI action table and what runs an action.
//!
//! An **action** is a named thing a key, the palette or the `:` line can ask
//! for. It is either a UI action (a function that changes the app: open an
//! overlay, move the focus) or a registry command (sent through the
//! [`CommandClient`](super::client::CommandClient), so the policy lock and the
//! audit log see a key press as they see `teapot <command>`). Keys never call
//! anything else.
//!
//! # Adding an action with a default key
//!
//! Every view and overlay bone has one marked slot in [`ACTIONS`] below. Put
//! your lines directly under your own `// bn-xxx:` comment and nowhere else;
//! your handler is a function in your own file.
//!
//! ```ignore
//! // bn-3lf: diff view.
//! ActionDef::ui("diff.open", crate::overlays::diff::open)
//!     .keys(&[(FLOWS, "d")])
//!     .hint("diff")
//!     .help("Diff the marked flows"),
//! ```
//!
//! and in `overlays/diff.rs`:
//!
//! ```ignore
//! pub fn open(app: &mut App) -> Cmd<Msg> {
//!     app.open(DiffView::new());
//!     Cmd::None
//! }
//! ```
//!
//! A command action is one line and needs no function:
//!
//! ```ignore
//! ActionDef::command("flows.replay", "flows.replay", r#"{"flow":"@sel"}"#)
//!     .keys(&[(FLOWS, "r")]).hint("replay").help("Replay the selected flow"),
//! ```
//!
//! - `id` is dotted lower case, unique, and is what a user keymap, the
//!   palette and tests name. For a command action the id may equal the
//!   command name.
//! - `keys` lists `(context, chord)`; use the context constants below
//!   (`GLOBAL` works in every view). Chords: `"r"`, `"Ctrl+p"`, `"g g"`.
//!   Leave `keys` out for an action that only the palette or `:` reaches.
//! - `hint` is one word for the footer; `help` is the line `?` shows.
//! - A user keymap can rebind or remove any key (`keymap.rs`).
//! - The table test (`app::actions::tests`) checks ids, chords, contexts,
//!   duplicate keys and that each command exists in the registry, so a
//!   mistake in your line fails your build, not someone else's.
//!
//! Overlays read keys through `app.keymap().resolve("<context>", key)` so the
//! user's rebinding applies there too.
//!
//! Owner: bn-1vd.

use std::time::Instant;

use serde_json::Value;
use teapot_api::registry::{CommandError, Confirmation, Envelope, WILL_DO, reason};

use super::client::Call;
use super::{App, Msg};
use crate::render_backend::keys::Dispatch;
use crate::render_backend::{Cmd, Event, Key};

/// An action's id: dotted lower case (`flows.replay`).
pub type ActionId = &'static str;

/// A UI action: runs with the whole app and says what to do next.
pub type UiHandler = fn(&mut App) -> Cmd<Msg>;

/// The context name of keys that work in every view.
pub const GLOBAL: &str = "";
/// The flow table and the message pane beside it (bn-3gx, bn-2un, bn-1ti).
pub const FLOWS: &str = "flows";
/// The filter bar (bn-13v).
pub const FILTER: &str = "filter";
/// The command line (bn-fh0).
pub const COMMAND: &str = "command";
/// The palette (bn-fh0).
pub const PALETTE: &str = "palette";
/// The help overlay (bn-pcp).
pub const HELP: &str = "help";
/// The log view (bn-pcp).
pub const LOG: &str = "log";
/// The diff view (bn-3lf).
pub const DIFF: &str = "diff";
/// The scope dialog (bn-2to).
pub const SCOPE: &str = "scope";
/// The request editor (bn-14o).
pub const EDITOR: &str = "editor";
/// The intercept queue and editor (bn-317).
pub const INTERCEPT: &str = "intercept";
// M3 (notes/m3-layout.md): each view bone adds its context under its slot.
// bn-1904: the Scripts view.
/// The Scripts view (bn-1904).
pub const SCRIPTS: &str = "scripts";
// M4 (notes/m4-layout.md): each view bone adds its context under its slot.
// bn-1ygk: the Sitemap view (`SITEMAP`).
/// The Sitemap view (bn-1ygk).
pub const SITEMAP: &str = "sitemap";

// bn-1upj: the Sessions view (`SESSIONS`).
/// The Sessions view (bn-1upj).
pub const SESSIONS: &str = "sessions";
// M5 (notes/m5-layout.md): each view bone adds its context under its slot.
// bn-3u30: the Findings view (`FINDINGS`).
/// The Findings view (bn-3u30).
pub const FINDINGS: &str = "findings";

// bn-26xc: the Leads view (`LEADS`).
/// The Leads view (bn-26xc).
pub const LEADS: &str = "leads";

// bn-20dy: the Jobs view (`JOBS`).
/// The Jobs view (bn-20dy).
pub const JOBS: &str = "jobs";
// M6 (notes/m6-layout.md): key contexts.
// bn-2tug: Tour overlay and progress.
// bn-q1xx: WebSocket message pane and editor.

/// What an action does.
#[derive(Debug, Clone, Copy)]
pub enum Target {
    /// Run this function.
    Ui(UiHandler),
    /// Send this registry command: its dotted name and its arguments as JSON
    /// text (an object; selectors such as `"@sel"` go in as strings and the
    /// engine resolves them).
    Command {
        /// The registry command.
        name: &'static str,
        /// The arguments, JSON text.
        args: &'static str,
    },
    /// A UI action whose function the named bone has not written yet. The key
    /// is bound and listed in help; pressing it only logs that. The bone
    /// replaces `pending` with `ui` on its own line.
    Pending(&'static str),
}

/// Actions that the footer and the help page show as one entry (the
/// navigation keys), so they take one hint and one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionGroup {
    /// The chord text of the entry (`↑↓`), the default keys in short.
    pub chord: &'static str,
    /// The footer word.
    pub hint: &'static str,
    /// The help line.
    pub help: &'static str,
}

/// One action: its id, its default keys, its texts and its target.
#[derive(Debug, Clone, Copy)]
pub struct ActionDef {
    /// Unique, dotted lower case.
    pub id: ActionId,
    /// One word for the footer.
    pub hint: &'static str,
    /// One line for help; also the label of each of its bindings.
    pub help: &'static str,
    /// Default keys: `(context, chord)`.
    pub keys: &'static [(&'static str, &'static str)],
    /// The entry that stands for this action in the footer and in help,
    /// shared with the other actions of the group.
    pub group: Option<ActionGroup>,
    /// What it does.
    pub target: Target,
}

impl ActionDef {
    /// A UI action.
    #[must_use]
    pub const fn ui(id: ActionId, handler: UiHandler) -> Self {
        Self::new(id, Target::Ui(handler))
    }

    /// A registry command action.
    #[must_use]
    pub const fn command(id: ActionId, name: &'static str, args: &'static str) -> Self {
        Self::new(id, Target::Command { name, args })
    }

    /// A UI action that `bone` still has to write.
    #[must_use]
    pub const fn pending(id: ActionId, bone: &'static str) -> Self {
        Self::new(id, Target::Pending(bone))
    }

    const fn new(id: ActionId, target: Target) -> Self {
        Self {
            id,
            hint: "",
            help: "",
            keys: &[],
            group: None,
            target,
        }
    }

    /// The default keys, `(context, chord)`.
    #[must_use]
    pub const fn keys(mut self, keys: &'static [(&'static str, &'static str)]) -> Self {
        self.keys = keys;
        self
    }

    /// The footer word.
    #[must_use]
    pub const fn hint(mut self, hint: &'static str) -> Self {
        self.hint = hint;
        self
    }

    /// The help line.
    #[must_use]
    pub const fn help(mut self, help: &'static str) -> Self {
        self.help = help;
        self
    }

    /// Shows this action's keys as part of `group`: one footer hint and one
    /// help row for the whole group.
    #[must_use]
    pub const fn group(mut self, group: ActionGroup) -> Self {
        self.group = Some(group);
        self
    }
}

/// The flow table's navigation keys: one footer hint and one help row.
const MOVE: ActionGroup = ActionGroup {
    chord: "↑↓",
    hint: "move",
    help: "Move: j/k or Up/Down, PageUp/PageDown, Home/End (g g, G)",
};

/// The Scripts view's navigation keys (bn-1904).
const SCRIPT_MOVE: ActionGroup = ActionGroup {
    chord: "↑↓",
    hint: "move",
    help: "Move between scripts: j/k or Up/Down",
};

/// The Sitemap view's navigation keys (bn-1ygk).
const SITEMAP_MOVE: ActionGroup = ActionGroup {
    chord: "↑↓",
    hint: "move",
    help: "Move in the tree or the flows pane: j/k or Up/Down, PageUp/PageDown",
};

/// Every action of the TUI. One marked slot per bone: put your lines under
/// your own comment, leave the blank lines between slots alone.
pub const ACTIONS: &[ActionDef] = &[
    // bn-1vd: the keys that need nothing from another bone. `q` and Ctrl-C
    // quit (bn-1cq decides what happens to paused flows before it does);
    // Ctrl-X is the stop key; `r` replays the selected flow.
    ActionDef::ui("app.quit", quit)
        .keys(&[(GLOBAL, "q"), (GLOBAL, "Ctrl+c")])
        .hint("quit")
        .help("Quit teapot"),
    ActionDef::command("stop", "stop", "{}")
        .keys(&[(GLOBAL, "Ctrl+x")])
        .hint("stop")
        .help("Stop every job and send teapot started"),
    ActionDef::command("flows.replay", "flows.replay", r#"{"flow":"@sel"}"#)
        .keys(&[(FLOWS, "r")])
        .hint("replay")
        .help("Replay the selected flow"),
    // bn-13v: filter bar.
    ActionDef::ui("filter.open", crate::overlays::filter_bar::open)
        .keys(&[(FLOWS, "f")])
        .hint("filter")
        .help("Filter the flow list"),
    ActionDef::ui("search.open", crate::overlays::filter_bar::search)
        .keys(&[(FLOWS, "/")])
        .hint("search")
        .help("Search flows"),
    ActionDef::ui(
        crate::overlays::filter_bar::REFRESH,
        crate::overlays::filter_bar::refresh,
    )
    .hint("refilter")
    .help("Run the filter again and rebuild the flow list"),
    // bn-fh0: command line and palette.
    ActionDef::ui(
        crate::overlays::command_line::OPEN,
        crate::overlays::command_line::open,
    )
    .keys(&[(GLOBAL, ":")])
    .hint("command")
    .help("Open the command line"),
    ActionDef::ui("palette.open", crate::overlays::palette::open)
        .keys(&[(GLOBAL, "Ctrl+p")])
        .hint("palette")
        .help("Open the command palette"),
    // bn-pcp: help and log view.
    ActionDef::ui("help.open", crate::overlays::help::open)
        .keys(&[(GLOBAL, "?")])
        .hint("help")
        .help("Show the keys that work here"),
    ActionDef::ui("log.open", crate::overlays::log_view::open)
        .keys(&[(GLOBAL, "L")])
        .hint("log")
        .help("Show the in-app log"),
    // bn-14o: request editor.
    ActionDef::ui("editor.open", crate::overlays::request_editor::open)
        .keys(&[(FLOWS, "e")])
        .hint("edit")
        .help("Edit the selected request and send it"),
    ActionDef::ui("editor.send", crate::overlays::request_editor::send)
        .keys(&[(EDITOR, "Ctrl+s")])
        .hint("send")
        .help("Send (one unit); an absolute URL moves the destination and updates an unchanged matching Host; Host alone does not move it"),
    ActionDef::ui("editor.diff", crate::overlays::request_editor::open_diff)
        .keys(&[(EDITOR, "Ctrl+d")])
        .hint("diff")
        .help("Compare the original with the send shown"),
    ActionDef::ui("editor.older", crate::overlays::request_editor::older)
        .keys(&[(EDITOR, "Ctrl+p")])
        .hint("older")
        .help("Show the previous send: its text and its response"),
    ActionDef::ui("editor.newer", crate::overlays::request_editor::newer)
        .keys(&[(EDITOR, "Ctrl+n")])
        .hint("newer")
        .help("Show the next send"),
    ActionDef::ui("editor.reset", crate::overlays::request_editor::reset)
        .keys(&[(EDITOR, "Ctrl+r")])
        .hint("original")
        .help("Put back the original request"),
    ActionDef::ui(
        "editor.focus",
        crate::overlays::request_editor::switch_focus,
    )
    .keys(&[(EDITOR, "Ctrl+o")])
    .hint("focus")
    .help("Move the keys between the request and the response (arrows scroll it)"),
    ActionDef::ui("editor.help", crate::overlays::request_editor::open_help)
        .keys(&[(EDITOR, "F1")])
        .hint("help")
        .help("Show the editor's keys"),
    ActionDef::ui(
        crate::overlays::request_editor::REFRESH,
        crate::overlays::request_editor::refresh,
    )
    .hint("reload")
    .help("Take in what the editor's worker read or sent"),
    ActionDef::ui(
        crate::overlays::request_editor::SEND_CONFIRMED,
        crate::overlays::request_editor::send_confirmed,
    )
    .hint("send")
    .help("Send the request the scope dialog added a host for"),
    // bn-317: intercept editor and queue.
    ActionDef::ui("intercept.open", crate::overlays::intercept::open)
        .keys(&[(GLOBAL, "i")])
        .hint("intercept")
        .help("Open the intercept queue: paused flows, the rules and the switch"),
    ActionDef::ui("intercept.edit", crate::overlays::intercept::edit)
        .keys(&[(INTERCEPT, "Enter")])
        .hint("edit")
        .help("Edit the paused request or response, then forward it"),
    ActionDef::ui("intercept.forward", crate::overlays::intercept::forward)
        .keys(&[(INTERCEPT, "f")])
        .hint("forward")
        .help("Forward the paused flow unchanged (it stays relayed)"),
    ActionDef::ui("intercept.drop", crate::overlays::intercept::drop_held)
        .keys(&[(INTERCEPT, "d")])
        .hint("drop")
        .help("Drop the paused flow (in the rules list: remove a rule)"),
    ActionDef::ui(
        "intercept.forward-all",
        crate::overlays::intercept::forward_all,
    )
    .keys(&[(INTERCEPT, "F")])
    .hint("all")
    .help("Forward every paused flow unchanged (asks first)"),
    ActionDef::ui("intercept.toggle", crate::overlays::intercept::toggle)
        .keys(&[(INTERCEPT, "i")])
        .hint("on/off")
        .help("Turn intercepting on or off"),
    ActionDef::ui("intercept.add-rule", crate::overlays::intercept::add_rule)
        .keys(&[(INTERCEPT, "a")])
        .hint("rule+")
        .help("Add a rule from the filter or the selected flow (asks first)"),
    ActionDef::ui("intercept.custom-rule", crate::overlays::intercept::custom_rule)
        .keys(&[(INTERCEPT, "A")])
        .hint("type rule")
        .help("Type an intercept rule filter here; Enter adds it, Esc cancels"),
    ActionDef::ui("intercept.pane", crate::overlays::intercept::switch_pane)
        .keys(&[(INTERCEPT, "Tab")])
        .hint("rules")
        .help("Move between the paused flows and the rules"),
    ActionDef::ui("intercept.help", crate::overlays::intercept::open_help)
        .keys(&[(INTERCEPT, "?")])
        .hint("help")
        .help("Show the intercept queue's keys"),
    ActionDef::ui("intercept.send", crate::overlays::intercept::send)
        .keys(&[(crate::overlays::intercept::EDIT, "Ctrl+s")])
        .hint("forward")
        .help("Forward; an absolute URL moves the destination and updates an unchanged matching Host; Host alone does not move it"),
    ActionDef::ui("intercept.original", crate::overlays::intercept::reset)
        .keys(&[(crate::overlays::intercept::EDIT, "Ctrl+r")])
        .hint("original")
        .help("Put back the paused message as it was"),
    ActionDef::ui(
        "intercept.edit-help",
        crate::overlays::intercept::open_edit_help,
    )
    .keys(&[(crate::overlays::intercept::EDIT, "F1")])
    .hint("help")
    .help("Show the intercept editor's keys"),
    ActionDef::ui(
        crate::overlays::intercept::POLL,
        crate::overlays::intercept::poll,
    )
    .hint("reread")
    .help("Read the intercept switch, queue and rules again"),
    ActionDef::ui(
        crate::overlays::intercept::REFRESH,
        crate::overlays::intercept::refresh,
    )
    .hint("reload")
    .help("Take in what the intercept worker read or did"),
    ActionDef::ui(
        crate::overlays::intercept::SEND_CONFIRMED,
        crate::overlays::intercept::send_confirmed,
    )
    .hint("forward")
    .help("Forward the edit the scope dialog added a host for"),
    ActionDef::ui(
        crate::overlays::intercept::FORWARD_ALL_CONFIRMED,
        crate::overlays::intercept::forward_all_confirmed,
    )
    .hint("all")
    .help("Forward every paused flow the dialog asked about"),
    ActionDef::ui(
        crate::overlays::intercept::RULE_CONFIRMED,
        crate::overlays::intercept::rule_confirmed,
    )
    .hint("rule+")
    .help("Add the intercept rule the dialog asked about"),
    ActionDef::ui(
        crate::overlays::intercept::RULE_SUBMIT,
        crate::overlays::intercept::submit_rule,
    )
    .hint("add rule")
    .help("Add the intercept rule typed in the rule field"),
    ActionDef::ui(
        crate::overlays::intercept::RULE_REMOVE_CONFIRMED,
        crate::overlays::intercept::rule_remove_confirmed,
    )
    .hint("rule-")
    .help("Remove the intercept rule the dialog asked about"),
    // bn-2kd: app shell.

    // bn-3gx: flow table.
    ActionDef::ui("flows.down", crate::views::flows::down)
        .keys(&[(FLOWS, "j"), (FLOWS, "Down")])
        .hint("down")
        .help("Select the next flow")
        .group(MOVE),
    ActionDef::ui("flows.up", crate::views::flows::up)
        .keys(&[(FLOWS, "k"), (FLOWS, "Up")])
        .hint("up")
        .help("Select the previous flow")
        .group(MOVE),
    ActionDef::ui("flows.page-down", crate::views::flows::page_down)
        .keys(&[(FLOWS, "PageDown")])
        .hint("page")
        .help("Move a page down")
        .group(MOVE),
    ActionDef::ui("flows.page-up", crate::views::flows::page_up)
        .keys(&[(FLOWS, "PageUp")])
        .hint("page")
        .help("Move a page up")
        .group(MOVE),
    ActionDef::ui("flows.first", crate::views::flows::first)
        .keys(&[(FLOWS, "Home"), (FLOWS, "g g")])
        .hint("first")
        .help("Select the oldest flow")
        .group(MOVE),
    ActionDef::ui("flows.last", crate::views::flows::last)
        .keys(&[(FLOWS, "End"), (FLOWS, "G")])
        .hint("follow")
        .help("Select the newest flow and follow new ones")
        .group(MOVE),
    ActionDef::ui("flows.mark", crate::views::flows::mark)
        .keys(&[(FLOWS, "Space")])
        .hint("mark")
        .help("Mark or unmark the selected flow"),
    ActionDef::ui("flows.sort", crate::views::flows::sort_next)
        .keys(&[(FLOWS, "o")])
        .hint("sort")
        .help("Sort by the next column (id, status, size, time, host, arrival)"),
    ActionDef::ui("flows.sort-reverse", crate::views::flows::sort_reverse)
        .keys(&[(FLOWS, "O")])
        .hint("reverse")
        .help("Reverse the sort order"),
    // bn-2un: HTTP message view.
    ActionDef::ui("message.next-tab", crate::views::flows::message::next_tab)
        .keys(&[(FLOWS, "Tab")])
        .hint("tab")
        .help("Show the next detail tab, including Messages on WebSocket flows"),
    ActionDef::ui("message.prev-tab", crate::views::flows::message::prev_tab)
        .keys(&[(FLOWS, "BackTab")])
        .hint("tab")
        .help("Show the previous message tab"),
    ActionDef::ui(
        "message.scroll-down",
        crate::views::flows::message::scroll_down,
    )
    .keys(&[(FLOWS, "J")])
    .hint("scroll")
    .help("Scroll the detail down or select the next WebSocket message"),
    ActionDef::ui("message.scroll-up", crate::views::flows::message::scroll_up)
        .keys(&[(FLOWS, "K")])
        .hint("scroll")
        .help("Scroll the detail up or select the previous WebSocket message"),
    ActionDef::ui(
        "message.half-page-down",
        crate::views::flows::message::half_page_down,
    )
    .keys(&[(FLOWS, "Ctrl+d")])
    .hint("scroll")
    .help("Scroll the message half a page down"),
    ActionDef::ui(
        "message.half-page-up",
        crate::views::flows::message::half_page_up,
    )
    .keys(&[(FLOWS, "Ctrl+u")])
    .hint("scroll")
    .help("Scroll the message half a page up"),
    ActionDef::ui("message.form", crate::views::flows::message::toggle_form)
        .keys(&[(FLOWS, "u")])
        .hint("upstream")
        .help("Show the other form: as received, or the captured sent form"),
    ActionDef::ui("message.fold", crate::views::flows::message::fold)
        .keys(&[(FLOWS, "z")])
        .hint("fold")
        .help("Fold or unfold the first JSON object or array on screen"),
    ActionDef::ui("message.fold-all", crate::views::flows::message::fold_all)
        .keys(&[(FLOWS, "Z")])
        .hint("fold all")
        .help("Fold every JSON object and array, or unfold them all"),
    ActionDef::ui(
        crate::views::flows::message::REFRESH,
        crate::views::flows::message::refresh,
    )
    .hint("reload")
    .help("Take in the flow the message pane fetched"),
    // bn-1ti: hex view, large bodies, OSC 52.
    ActionDef::ui("body.whole", crate::views::flows::large_body::whole)
        .keys(&[(FLOWS, "w")])
        .hint("whole")
        .help("Show the tab's body whole, however long, or close that view"),
    ActionDef::ui("body.hex", crate::views::flows::large_body::hex_view)
        .keys(&[(FLOWS, "x")])
        .hint("hex")
        .help("Show the tab's body in hex (offset, hex, ASCII), or close that view"),
    ActionDef::ui("body.start", crate::views::flows::large_body::start)
        .keys(&[(FLOWS, "<")])
        .hint("start")
        .help("Go to the start of the whole body or hex view"),
    ActionDef::ui("body.end", crate::views::flows::large_body::end)
        .keys(&[(FLOWS, ">")])
        .hint("end")
        .help("Go to the end of the whole body or hex view"),
    ActionDef::ui(
        crate::views::flows::large_body::REFRESH,
        crate::views::flows::large_body::refresh,
    )
    .hint("reload")
    .help("Take in the body bytes a worker read"),
    ActionDef::ui("copy.url", crate::views::flows::copy::url)
        .keys(&[(FLOWS, "y u")])
        .hint("copy")
        .help("Copy the selected flow's URL"),
    ActionDef::ui("copy.header", crate::views::flows::copy::header)
        .keys(&[(FLOWS, "y h")])
        .hint("copy")
        .help("Copy a header value of the tab's message (pick it from a list)"),
    ActionDef::ui("copy.body", crate::views::flows::copy::body)
        .keys(&[(FLOWS, "y b")])
        .hint("copy")
        .help("Copy the tab's body, when it is whole and small enough"),
    ActionDef::ui("copy.curl", crate::views::flows::copy::curl)
        .keys(&[(FLOWS, "y c")])
        .hint("copy")
        .help("Copy the flow as a curl command (complete: it holds credentials)"),
    ActionDef::ui(
        crate::views::flows::copy::DONE,
        crate::views::flows::copy::done,
    )
    .hint("copied")
    .help("Copy what the export or the header picker gave"),
    // bn-3lf: diff view.
    ActionDef::ui("diff.open", crate::overlays::diff::open)
        .keys(&[(FLOWS, "d")])
        .hint("diff")
        .help("Compare the marked flows, or the selected flow with its parent"),
    ActionDef::ui("diff.parent", crate::overlays::diff::open_parent)
        .keys(&[(FLOWS, "D")])
        .hint("vs parent")
        .help("Compare the selected flow with the flow it was replayed from"),
    ActionDef::ui("diff.request-form", crate::overlays::diff::refresh)
        .keys(&[(DIFF, "u")])
        .hint("request form")
        .help("Switch between captured sent forms and client-received originals"),
    ActionDef::ui(
        crate::overlays::diff::REFRESH,
        crate::overlays::diff::refresh,
    )
    .hint("redraw")
    .help("Draw the diff a worker finished"),
    // bn-2to: scope in the TUI.
    ActionDef::ui("scope.add-selected", crate::overlays::scope::add_selected)
        .keys(&[(FLOWS, "S")])
        .hint("scope+")
        .help("Add the selected flow's origin to scope (asks first)"),
    ActionDef::ui("scope.open", crate::overlays::scope::open)
        .keys(&[(FLOWS, "s")])
        .hint("scope")
        .help("Show the scope (d removes an entry)"),
    ActionDef::ui(crate::overlays::scope::APPLY, crate::overlays::scope::apply)
        .hint("scope")
        .help("Carry out the scope change a dialog confirmed"),
    // M3 (notes/m3-layout.md): each bone adds its lines directly under its own slot.
    // bn-1904: Scripts view (reload, show the trust command); the script
    // commands' palette entries come from the catalog, not from this table.
    ActionDef::ui("scripts.show", crate::views::scripts::show)
        .keys(&[(FLOWS, "2")])
        .hint("scripts")
        .help("Show the Scripts view"),
    ActionDef::ui("flows.show", crate::views::scripts::show_flows)
        .keys(&[(SCRIPTS, "1")])
        .hint("flows")
        .help("Show the Flows view"),
    ActionDef::ui("scripts.down", crate::views::scripts::down)
        .keys(&[(SCRIPTS, "j"), (SCRIPTS, "Down")])
        .hint("down")
        .help("Select the next script")
        .group(SCRIPT_MOVE),
    ActionDef::ui("scripts.up", crate::views::scripts::up)
        .keys(&[(SCRIPTS, "k"), (SCRIPTS, "Up")])
        .hint("up")
        .help("Select the previous script")
        .group(SCRIPT_MOVE),
    ActionDef::command(crate::views::scripts::RELOAD, "scripts.reload", "{}")
        .keys(&[(SCRIPTS, "r")])
        .hint("reload")
        .help("Reload the scripts (scripts reload)"),
    ActionDef::ui("scripts.trust", crate::views::scripts::show_trust)
        .keys(&[(SCRIPTS, "t")])
        .hint("trust")
        .help("Show the command that trusts the selected script (run it in a terminal)"),
    ActionDef::ui(
        crate::views::scripts::REFRESHED,
        crate::views::scripts::refreshed,
    )
    .hint("scripts")
    .help("Take in the scripts a worker read"),
    // bn-2dne: noise toggle in the flow table.
    ActionDef::ui(
        crate::views::flows::noise::TOGGLE,
        crate::views::flows::noise::toggle,
    )
    .keys(&[(FLOWS, "n")])
    .hint("noise")
    .help("Hide or show noise (static assets, telemetry, the browser's own calls)"),
    ActionDef::ui(
        crate::views::flows::noise::REFRESH,
        crate::views::flows::noise::refresh,
    )
    .hint("noise")
    .help("Take in the hidden-noise count a worker read"),
    // bn-11e7: accept (`S`, above) or dismiss the scope offer.
    ActionDef::ui(
        crate::shell::scope_offer::DISMISS,
        crate::shell::scope_offer::dismiss,
    )
    .keys(&[(FLOWS, "X")])
    .hint("dismiss offer")
    .help("Dismiss the offer on the status row: scope (S opens it) or session (c saves it)"),
    ActionDef::ui(
        crate::shell::scope_offer::UNDO,
        crate::shell::scope_offer::undo_filter,
    )
    .keys(&[(FLOWS, "F")])
    .hint("unfilter")
    .help("Show every flow again after the scope suggestion filtered the table"),
    ActionDef::ui(
        crate::shell::scope_offer::REFRESHED,
        crate::shell::scope_offer::refreshed,
    )
    .hint("offer")
    .help("Take in the scope suggestions a worker read"),
    // M4 (notes/m4-layout.md): each bone adds its lines directly under its own slot.
    // bn-1ygk: Sitemap view (show it, move, expand, filter Flows by the node).
    ActionDef::ui(crate::views::sitemap::SHOW, crate::views::sitemap::show)
        .keys(&[(FLOWS, "3"), (SCRIPTS, "3")])
        .hint("sitemap")
        .help("Show the Sitemap view"),
    ActionDef::ui("sitemap.to-flows", crate::views::sitemap::show_flows)
        .keys(&[(SITEMAP, "1")])
        .hint("flows")
        .help("Show the Flows view"),
    ActionDef::ui("sitemap.to-scripts", crate::views::sitemap::show_scripts)
        .keys(&[(SITEMAP, "2")])
        .hint("scripts")
        .help("Show the Scripts view"),
    ActionDef::ui("sitemap.down", crate::views::sitemap::down)
        .keys(&[(SITEMAP, "j"), (SITEMAP, "Down")])
        .hint("down")
        .help("Select the next row")
        .group(SITEMAP_MOVE),
    ActionDef::ui("sitemap.up", crate::views::sitemap::up)
        .keys(&[(SITEMAP, "k"), (SITEMAP, "Up")])
        .hint("up")
        .help("Select the previous row")
        .group(SITEMAP_MOVE),
    ActionDef::ui("sitemap.page-down", crate::views::sitemap::page_down)
        .keys(&[(SITEMAP, "PageDown")])
        .hint("page")
        .help("Move a page down")
        .group(SITEMAP_MOVE),
    ActionDef::ui("sitemap.page-up", crate::views::sitemap::page_up)
        .keys(&[(SITEMAP, "PageUp")])
        .hint("page")
        .help("Move a page up")
        .group(SITEMAP_MOVE),
    ActionDef::ui("sitemap.expand", crate::views::sitemap::expand)
        .keys(&[(SITEMAP, "l"), (SITEMAP, "Right")])
        .hint("open")
        .help("Open the selected host or directory (asks the engine for that branch)"),
    ActionDef::ui("sitemap.collapse", crate::views::sitemap::collapse)
        .keys(&[(SITEMAP, "h"), (SITEMAP, "Left")])
        .hint("close")
        .help("Close the selected branch, or go to its parent"),
    ActionDef::ui("sitemap.enter", crate::views::sitemap::enter)
        .keys(&[(SITEMAP, "Enter")])
        .hint("open/close")
        .help("Open or close the branch; in the flows pane, open the flow in Flows"),
    ActionDef::ui("sitemap.pane", crate::views::sitemap::switch_pane)
        .keys(&[(SITEMAP, "Tab")])
        .hint("pane")
        .help("Move the keys between the tree and the endpoint's flows"),
    ActionDef::ui("sitemap.filter", crate::views::sitemap::filter_flows)
        .keys(&[(SITEMAP, "f")])
        .hint("filter flows")
        .help("Show Flows filtered to the selected endpoint (shape:<key>)"),
    ActionDef::ui(
        "sitemap.out-of-scope",
        crate::views::sitemap::toggle_out_of_scope,
    )
    .keys(&[(SITEMAP, "o")])
    .hint("out of scope")
    .help("Show or hide the hosts judged out of scope"),
    ActionDef::ui("sitemap.probes", crate::views::sitemap::toggle_probes)
        .keys(&[(SITEMAP, "p")])
        .hint("probes")
        .help("Show or hide the endpoints only scan and fuzz probes reached, with no answer below 400"),
    ActionDef::ui("sitemap.reread", crate::views::sitemap::refresh_now)
        .keys(&[(SITEMAP, "r")])
        .hint("reread")
        .help("Read the site map again"),
    ActionDef::ui(
        crate::views::sitemap::REFRESHED,
        crate::views::sitemap::refreshed,
    )
    .hint("sitemap")
    .help("Take in the part of the site map a worker read"),
    ActionDef::ui(
        crate::views::sitemap::FLOWS_READ,
        crate::views::sitemap::flows_read,
    )
    .hint("flows")
    .help("Take in the flows of the endpoint a worker read"),
    // bn-1upj: Sessions view (check, compare, macros run, use; the matrix cell's diff).
    ActionDef::ui(crate::views::sessions::SHOW, crate::views::sessions::show)
        .keys(&[(FLOWS, "4"), (SCRIPTS, "4"), (SITEMAP, "4")])
        .hint("sessions")
        .help("Show the Sessions view (sessions, authorization matrix, macros)"),
    ActionDef::ui("sessions-view.to-flows", crate::views::sessions::show_flows)
        .keys(&[(SESSIONS, "1")])
        .hint("flows")
        .help("Show the Flows view"),
    ActionDef::ui(
        "sessions-view.to-scripts",
        crate::views::sessions::show_scripts,
    )
    .keys(&[(SESSIONS, "2")])
    .hint("scripts")
    .help("Show the Scripts view"),
    ActionDef::ui(
        "sessions-view.to-sitemap",
        crate::views::sessions::show_sitemap,
    )
    .keys(&[(SESSIONS, "3")])
    .hint("sitemap")
    .help("Show the Sitemap view"),
    ActionDef::ui("sessions-view.down", crate::views::sessions::down)
        .keys(&[(SESSIONS, "j"), (SESSIONS, "Down")])
        .hint("down")
        .help("Select the next row")
        .group(crate::views::sessions::MOVE),
    ActionDef::ui("sessions-view.up", crate::views::sessions::up)
        .keys(&[(SESSIONS, "k"), (SESSIONS, "Up")])
        .hint("up")
        .help("Select the previous row")
        .group(crate::views::sessions::MOVE),
    ActionDef::ui("sessions-view.left", crate::views::sessions::left)
        .keys(&[(SESSIONS, "h"), (SESSIONS, "Left")])
        .hint("left")
        .help("Select the cell to the left (Matrix panel)")
        .group(crate::views::sessions::MOVE),
    ActionDef::ui("sessions-view.right", crate::views::sessions::right)
        .keys(&[(SESSIONS, "l"), (SESSIONS, "Right")])
        .hint("right")
        .help("Select the cell to the right (Matrix panel)")
        .group(crate::views::sessions::MOVE),
    ActionDef::ui("sessions-view.page-down", crate::views::sessions::page_down)
        .keys(&[(SESSIONS, "PageDown")])
        .hint("page")
        .help("Move a page down")
        .group(crate::views::sessions::MOVE),
    ActionDef::ui("sessions-view.page-up", crate::views::sessions::page_up)
        .keys(&[(SESSIONS, "PageUp")])
        .hint("page")
        .help("Move a page up")
        .group(crate::views::sessions::MOVE),
    ActionDef::ui("sessions-view.first", crate::views::sessions::first)
        .keys(&[(SESSIONS, "Home"), (SESSIONS, "g g")])
        .hint("first")
        .help("Select the first row")
        .group(crate::views::sessions::MOVE),
    ActionDef::ui("sessions-view.last", crate::views::sessions::last)
        .keys(&[(SESSIONS, "End"), (SESSIONS, "G")])
        .hint("last")
        .help("Select the last row")
        .group(crate::views::sessions::MOVE),
    ActionDef::ui(
        "sessions-view.next-panel",
        crate::views::sessions::next_panel,
    )
    .keys(&[(SESSIONS, "Tab")])
    .hint("panel")
    .help("Show the next panel: Sessions, Matrix, Macros"),
    ActionDef::ui(
        "sessions-view.prev-panel",
        crate::views::sessions::prev_panel,
    )
    .keys(&[(SESSIONS, "BackTab")])
    .hint("panel")
    .help("Show the previous panel"),
    ActionDef::ui("sessions-view.enter", crate::views::sessions::enter)
        .keys(&[(SESSIONS, "Enter")])
        .hint("open")
        .help(
            "Sessions: show or hide the details; on an evidence flow, open it in Flows. \
             Matrix: diff the cell's reference and candidate flows. Macros: show the steps. \
             The diff shows the two captured flows as stored, including their Cookie and \
             Authorization headers",
        ),
    ActionDef::ui("sessions-view.check", crate::views::sessions::check)
        .keys(&[(SESSIONS, "c")])
        .hint("check")
        .help("Check the selected session is logged in (sessions check: 2 requests)"),
    ActionDef::ui("sessions-view.use", crate::views::sessions::use_default)
        .keys(&[(SESSIONS, "u")])
        .hint("use")
        .help("Make the selected session the project default (sessions use)"),
    ActionDef::ui("sessions-view.resume", crate::views::sessions::resume)
        .keys(&[(SESSIONS, "R")])
        .hint("resume")
        .help("Make the selected paused session active again (sessions resume; asks first)"),
    ActionDef::ui("sessions-view.compare", crate::views::sessions::compare)
        .keys(&[(SESSIONS, "a")])
        .hint("compare")
        .help(
            "Compare the flows of the Flows filter as other sessions (authz compare, GET and \
             HEAD only; counts first, then asks)",
        ),
    ActionDef::ui(
        "sessions-view.surprising",
        crate::views::sessions::toggle_surprising,
    )
    .keys(&[(SESSIONS, "s")])
    .hint("surprising")
    .help("Show only the surprising rows of the matrix, or every row"),
    ActionDef::ui("sessions-view.run-macro", crate::views::sessions::run_macro)
        .keys(&[(SESSIONS, "r")])
        .hint("run")
        .help(
            "Run the selected macro (macros run; asks first, naming the steps that change state)",
        ),
    ActionDef::ui("sessions-view.reread", crate::views::sessions::reread)
        .keys(&[(SESSIONS, "Ctrl+r")])
        .hint("reread")
        .help("Read the sessions, the matrix and the macros again"),
    ActionDef::ui(
        crate::views::sessions::ARRIVED,
        crate::views::sessions::arrived,
    )
    .hint("sessions")
    .help("Take in what a Sessions view worker read or ran"),
    ActionDef::ui(
        crate::views::sessions::COMPARE_CHOSEN,
        crate::views::sessions::compare_chosen,
    )
    .hint("compare")
    .help("Count what a comparison as the chosen sessions would send"),
    // bn-29ty: the macro dialog's Enter.
    ActionDef::ui(
        crate::views::sessions::MACRO_AS_CHOSEN,
        crate::views::sessions::macro_as_chosen,
    )
    .hint("run")
    .help("Ask what running the macro as the chosen session sends"),
    // bn-31vi: the jobs count (and `B`); bn-20dy: it now shows the Jobs view
    // instead of the result overlay. The editor's session selector follows.
    ActionDef::ui(
        crate::shell::session_state::JOBS_OPEN,
        crate::views::jobs::show,
    )
    .keys(&[(GLOBAL, "B")])
    .hint("jobs")
    .help("Show the Jobs view (the header's jobs: N)"),
    ActionDef::ui(
        crate::shell::session_state::REFRESHED,
        crate::shell::session_state::refreshed,
    )
    .hint("session")
    .help("Take in the default session a worker read for the header"),
    ActionDef::ui(
        "editor.session",
        crate::overlays::request_editor::next_session,
    )
    .keys(&[(EDITOR, "Ctrl+t")])
    .hint("session")
    .help("Choose the session the send goes as: default, each session, anon, none"),
    // M5 (notes/m5-layout.md): each bone adds its lines directly under its own
    // slot. The view keys: 5 Findings, 6 Leads, 7 Jobs.
    // bn-3u30: Findings view (show it, move, dismiss, export, repro --verify).
    ActionDef::ui(crate::views::findings::SHOW, crate::views::findings::show)
        .keys(&[
            (FLOWS, "5"),
            (SCRIPTS, "5"),
            (SITEMAP, "5"),
            (SESSIONS, "5"),
        ])
        .hint("findings")
        .help("Show the Findings view (findings by severity, with the detail of one)"),
    ActionDef::ui("findings-view.to-flows", crate::views::findings::show_flows)
        .keys(&[(FINDINGS, "1")])
        .hint("flows")
        .help("Show the Flows view"),
    ActionDef::ui(
        "findings-view.to-scripts",
        crate::views::findings::show_scripts,
    )
    .keys(&[(FINDINGS, "2")])
    .hint("scripts")
    .help("Show the Scripts view"),
    ActionDef::ui(
        "findings-view.to-sitemap",
        crate::views::findings::show_sitemap,
    )
    .keys(&[(FINDINGS, "3")])
    .hint("sitemap")
    .help("Show the Sitemap view"),
    ActionDef::ui(
        "findings-view.to-sessions",
        crate::views::findings::show_sessions,
    )
    .keys(&[(FINDINGS, "4")])
    .hint("sessions")
    .help("Show the Sessions view"),
    ActionDef::ui("findings-view.down", crate::views::findings::down)
        .keys(&[(FINDINGS, "j"), (FINDINGS, "Down")])
        .hint("down")
        .help("Select the next finding (in the detail pane: the next flow)")
        .group(crate::views::findings::MOVE),
    ActionDef::ui("findings-view.up", crate::views::findings::up)
        .keys(&[(FINDINGS, "k"), (FINDINGS, "Up")])
        .hint("up")
        .help("Select the previous finding (in the detail pane: the previous flow)")
        .group(crate::views::findings::MOVE),
    ActionDef::ui("findings-view.page-down", crate::views::findings::page_down)
        .keys(&[(FINDINGS, "PageDown")])
        .hint("page")
        .help("Move a page down (in the detail pane: scroll)")
        .group(crate::views::findings::MOVE),
    ActionDef::ui("findings-view.page-up", crate::views::findings::page_up)
        .keys(&[(FINDINGS, "PageUp")])
        .hint("page")
        .help("Move a page up (in the detail pane: scroll)")
        .group(crate::views::findings::MOVE),
    ActionDef::ui("findings-view.first", crate::views::findings::first)
        .keys(&[(FINDINGS, "Home"), (FINDINGS, "g g")])
        .hint("first")
        .help("Select the first finding")
        .group(crate::views::findings::MOVE),
    ActionDef::ui("findings-view.last", crate::views::findings::last)
        .keys(&[(FINDINGS, "End"), (FINDINGS, "G")])
        .hint("last")
        .help("Select the last finding held (more are read as you move down)")
        .group(crate::views::findings::MOVE),
    ActionDef::ui("findings-view.focus", crate::views::findings::switch_focus)
        .keys(&[(FINDINGS, "Tab"), (FINDINGS, "BackTab")])
        .hint("pane")
        .help("Move the keys between the findings and the detail pane"),
    ActionDef::ui("findings-view.enter", crate::views::findings::enter)
        .keys(&[(FINDINGS, "Enter")])
        .hint("open")
        .help(
            "In the list: go to the detail pane. On an evidence or reproduction flow in the \
             detail pane: show it in Flows",
        ),
    ActionDef::ui("findings-view.dismiss", crate::views::findings::dismiss)
        .keys(&[(FINDINGS, "d")])
        .hint("dismiss")
        .help("Dismiss the selected finding with a reason (findings dismiss; reversible)"),
    ActionDef::ui("findings-view.fix", crate::views::findings::fix)
        .keys(&[(FINDINGS, "f")])
        .hint("fix")
        .help(
            "Mark the selected finding fixed, with a reason (findings fix; a dismissed finding \
             is opened again first)",
        ),
    ActionDef::ui("findings-view.reopen", crate::views::findings::reopen)
        .keys(&[(FINDINGS, "o")])
        .hint("reopen")
        .help("Open the selected fixed or dismissed finding again, with a reason (findings reopen)"),
    ActionDef::ui("findings-view.verify", crate::views::findings::verify)
        .keys(&[(FINDINGS, "v")])
        .hint("verify")
        .help(
            "Send the selected finding's reproduction once and say whether it still happens \
             (findings repro --verify; a request that is not GET or HEAD asks first)",
        ),
    ActionDef::ui("findings-view.export", crate::views::findings::export)
        .keys(&[(FINDINGS, "x")])
        .hint("export")
        .help("Export the findings: opens the command line with `findings export` typed"),
    ActionDef::ui("findings-view.state", crate::views::findings::cycle_state)
        .keys(&[(FINDINGS, "s")])
        .hint("state")
        .help("Show open findings, dismissed ones, or every state"),
    ActionDef::ui(
        "findings-view.grouped",
        crate::views::findings::toggle_grouped,
    )
    .keys(&[(FINDINGS, "u")])
    .hint("group")
    .help("One row per finding, or duplicates grouped again"),
    ActionDef::ui("findings-view.reread", crate::views::findings::reread)
        .keys(&[(FINDINGS, "Ctrl+r")])
        .hint("reread")
        .help("Read the findings again"),
    ActionDef::ui(
        crate::views::findings::ARRIVED,
        crate::views::findings::arrived,
    )
    .hint("findings")
    .help("Take in what a Findings view worker read or ran"),
    ActionDef::ui(
        crate::views::findings::DISMISS_CHOSEN,
        crate::views::findings::dismiss_chosen,
    )
    .hint("dismiss")
    .help("Dismiss the finding with the reason the prompt took"),
    ActionDef::ui(
        crate::views::findings::FIX_CHOSEN,
        crate::views::findings::fix_chosen,
    )
    .hint("fix")
    .help("Mark the finding fixed with the reason the prompt took"),
    ActionDef::ui(
        crate::views::findings::REOPEN_CHOSEN,
        crate::views::findings::reopen_chosen,
    )
    .hint("reopen")
    .help("Open the finding again with the reason the prompt took"),
    // bn-26xc: Leads view (show it, move, Enter to the `:` line, dismiss).
    ActionDef::ui(crate::views::leads::SHOW, crate::views::leads::show)
        .keys(&[
            (FLOWS, "6"),
            (SCRIPTS, "6"),
            (SITEMAP, "6"),
            (SESSIONS, "6"),
            (FINDINGS, "6"),
        ])
        .hint("leads")
        .help("Show the Leads view (the ranked leads, with the command that follows each up)"),
    ActionDef::ui("leads-view.to-flows", crate::views::leads::show_flows)
        .keys(&[(LEADS, "1")])
        .hint("flows")
        .help("Show the Flows view"),
    ActionDef::ui("leads-view.to-scripts", crate::views::leads::show_scripts)
        .keys(&[(LEADS, "2")])
        .hint("scripts")
        .help("Show the Scripts view"),
    ActionDef::ui("leads-view.to-sitemap", crate::views::leads::show_sitemap)
        .keys(&[(LEADS, "3")])
        .hint("sitemap")
        .help("Show the Sitemap view"),
    ActionDef::ui("leads-view.to-sessions", crate::views::leads::show_sessions)
        .keys(&[(LEADS, "4")])
        .hint("sessions")
        .help("Show the Sessions view"),
    ActionDef::ui("leads-view.to-findings", crate::views::leads::show_findings)
        .keys(&[(LEADS, "5")])
        .hint("findings")
        .help("Show the Findings view"),
    ActionDef::ui("leads-view.down", crate::views::leads::down)
        .keys(&[(LEADS, "j"), (LEADS, "Down")])
        .hint("down")
        .help("Select the next lead")
        .group(crate::views::leads::MOVE),
    ActionDef::ui("leads-view.up", crate::views::leads::up)
        .keys(&[(LEADS, "k"), (LEADS, "Up")])
        .hint("up")
        .help("Select the previous lead")
        .group(crate::views::leads::MOVE),
    ActionDef::ui("leads-view.page-down", crate::views::leads::page_down)
        .keys(&[(LEADS, "PageDown")])
        .hint("page")
        .help("Move a page down")
        .group(crate::views::leads::MOVE),
    ActionDef::ui("leads-view.page-up", crate::views::leads::page_up)
        .keys(&[(LEADS, "PageUp")])
        .hint("page")
        .help("Move a page up")
        .group(crate::views::leads::MOVE),
    ActionDef::ui("leads-view.first", crate::views::leads::first)
        .keys(&[(LEADS, "Home"), (LEADS, "g g")])
        .hint("first")
        .help("Select the first (best) lead")
        .group(crate::views::leads::MOVE),
    ActionDef::ui("leads-view.last", crate::views::leads::last)
        .keys(&[(LEADS, "End"), (LEADS, "G")])
        .hint("last")
        .help("Select the last lead held (more are read as you move down)")
        .group(crate::views::leads::MOVE),
    ActionDef::ui("leads-view.enter", crate::views::leads::enter)
        .keys(&[(LEADS, "Enter")])
        .hint("follow up")
        .help(
            "Put the lead's follow-up command on the : line to run or edit (it is never run \
             for you)",
        ),
    ActionDef::ui("leads-view.open-flow", crate::views::leads::open_first_flow)
        .keys(&[(LEADS, "o")])
        .hint("flow")
        .help("Show the lead's first flow in Flows"),
    ActionDef::ui("leads-view.dismiss", crate::views::leads::dismiss)
        .keys(&[(LEADS, "d")])
        .hint("dismiss")
        .help(
            "Dismiss the selected lead, its rule on its endpoint, or its rule everywhere \
             (leads dismiss; reversible)",
        ),
    ActionDef::ui("leads-view.state", crate::views::leads::cycle_state)
        .keys(&[(LEADS, "s")])
        .hint("state")
        .help("Show open leads, dismissed ones, promoted ones, or every state"),
    ActionDef::ui("leads-view.tested", crate::views::leads::cycle_tested)
        .keys(&[(LEADS, "t")])
        .hint("tested")
        .help("Show every lead, only the untested ones, or only the tested ones"),
    ActionDef::ui("leads-view.reread", crate::views::leads::reread)
        .keys(&[(LEADS, "Ctrl+r")])
        .hint("reread")
        .help("Read the leads again"),
    ActionDef::ui(crate::views::leads::ARRIVED, crate::views::leads::arrived)
        .hint("leads")
        .help("Take in what a Leads view worker read or ran"),
    ActionDef::ui(
        crate::views::leads::DISMISS_CHOSEN,
        crate::views::leads::dismiss_chosen,
    )
    .hint("dismiss")
    .help("Dismiss with the scope and reason the prompt took"),
    // bn-20dy: Jobs view (show it, move, stop; the header's `jobs: N` opens
    // it, replacing bn-31vi's overlay action above).
    ActionDef::ui(crate::views::jobs::SHOW, crate::views::jobs::show)
        .keys(&[
            (FLOWS, "7"),
            (SCRIPTS, "7"),
            (SITEMAP, "7"),
            (SESSIONS, "7"),
            (FINDINGS, "7"),
            (LEADS, "7"),
        ])
        .hint("jobs")
        .help("Show the Jobs view (crawls, scans, fuzz runs and races: progress, results, stop)"),
    ActionDef::ui("jobs-view.to-flows", crate::views::jobs::show_flows)
        .keys(&[(JOBS, "1")])
        .hint("flows")
        .help("Show the Flows view"),
    ActionDef::ui("jobs-view.to-scripts", crate::views::jobs::show_scripts)
        .keys(&[(JOBS, "2")])
        .hint("scripts")
        .help("Show the Scripts view"),
    ActionDef::ui("jobs-view.to-sitemap", crate::views::jobs::show_sitemap)
        .keys(&[(JOBS, "3")])
        .hint("sitemap")
        .help("Show the Sitemap view"),
    ActionDef::ui("jobs-view.to-sessions", crate::views::jobs::show_sessions)
        .keys(&[(JOBS, "4")])
        .hint("sessions")
        .help("Show the Sessions view"),
    ActionDef::ui("jobs-view.to-findings", crate::views::jobs::show_findings)
        .keys(&[(JOBS, "5")])
        .hint("findings")
        .help("Show the Findings view"),
    ActionDef::ui("jobs-view.to-leads", crate::views::jobs::show_leads)
        .keys(&[(JOBS, "6")])
        .hint("leads")
        .help("Show the Leads view"),
    ActionDef::ui("jobs-view.down", crate::views::jobs::down)
        .keys(&[(JOBS, "j"), (JOBS, "Down")])
        .hint("down")
        .help("Select the next job (in the detail: the next result row)")
        .group(crate::views::jobs::MOVE),
    ActionDef::ui("jobs-view.up", crate::views::jobs::up)
        .keys(&[(JOBS, "k"), (JOBS, "Up")])
        .hint("up")
        .help("Select the previous job (in the detail: the previous result row)")
        .group(crate::views::jobs::MOVE),
    ActionDef::ui("jobs-view.page-down", crate::views::jobs::page_down)
        .keys(&[(JOBS, "PageDown")])
        .hint("page")
        .help("Move a page down")
        .group(crate::views::jobs::MOVE),
    ActionDef::ui("jobs-view.page-up", crate::views::jobs::page_up)
        .keys(&[(JOBS, "PageUp")])
        .hint("page")
        .help("Move a page up")
        .group(crate::views::jobs::MOVE),
    ActionDef::ui("jobs-view.first", crate::views::jobs::first)
        .keys(&[(JOBS, "Home"), (JOBS, "g g")])
        .hint("first")
        .help("Select the first (newest) job, or the first result row")
        .group(crate::views::jobs::MOVE),
    ActionDef::ui("jobs-view.last", crate::views::jobs::last)
        .keys(&[(JOBS, "End"), (JOBS, "G")])
        .hint("last")
        .help("Select the last job held (more are read as you move down), or the last result row")
        .group(crate::views::jobs::MOVE),
    ActionDef::ui("jobs-view.left", crate::views::jobs::left)
        .keys(&[(JOBS, "h"), (JOBS, "Left")])
        .hint("column")
        .help("Select the previous column of the result grid"),
    ActionDef::ui("jobs-view.right", crate::views::jobs::right)
        .keys(&[(JOBS, "l"), (JOBS, "Right")])
        .hint("column")
        .help("Select the next column of the result grid"),
    ActionDef::ui("jobs-view.focus", crate::views::jobs::switch_focus)
        .keys(&[(JOBS, "Tab"), (JOBS, "BackTab")])
        .hint("pane")
        .help("Move the keys between the list of jobs and the detail (the result grid)"),
    ActionDef::ui("jobs-view.summary-up", crate::views::jobs::race_summary_up)
        .keys(&[(JOBS, "[")])
        .hint("summary up")
        .help("Scroll the race summary up")
        .group(crate::views::jobs::MOVE),
    ActionDef::ui("jobs-view.summary-down", crate::views::jobs::race_summary_down)
        .keys(&[(JOBS, "]")])
        .hint("summary down")
        .help("Scroll the race summary down")
        .group(crate::views::jobs::MOVE),
    ActionDef::ui("jobs-view.enter", crate::views::jobs::enter)
        .keys(&[(JOBS, "Enter")])
        .hint("open")
        .help("In the list: go to the detail. On a result row: show its flow in Flows"),
    ActionDef::ui("jobs-view.open-flow", crate::views::jobs::open_flow)
        .keys(&[(JOBS, "o")])
        .hint("flow")
        .help("Show the selected result row's flow in Flows"),
    ActionDef::ui("jobs-view.sort", crate::views::jobs::sort)
        .keys(&[(JOBS, "s")])
        .hint("sort")
        .help(
            "Order a fuzz job's rows by the selected column (the engine sorts: status, length, \
             time, similarity; the payload column is the order sent); again flips it",
        ),
    ActionDef::ui("jobs-view.matched", crate::views::jobs::toggle_matched)
        .keys(&[(JOBS, "m")])
        .hint("matched")
        .help("Show only the fuzz rows the match rule held on, or every row"),
    ActionDef::ui("jobs-view.running", crate::views::jobs::toggle_running)
        .keys(&[(JOBS, "f")])
        .hint("running")
        .help("Show every job, or only the running ones"),
    ActionDef::ui("jobs-view.stop", crate::views::jobs::stop)
        .keys(&[(JOBS, "x")])
        .hint("stop job")
        .help(
            "Stop the selected running job (asks first: its requests in flight are cut and \
             nothing more is sent; jobs stop)",
        ),
    ActionDef::ui("jobs-view.reread", crate::views::jobs::reread)
        .keys(&[(JOBS, "Ctrl+r")])
        .hint("reread")
        .help("Read the jobs again"),
    ActionDef::ui(crate::views::jobs::ARRIVED, crate::views::jobs::arrived)
        .hint("jobs")
        .help("Take in what a Jobs view worker read or ran"),
    ActionDef::ui(
        crate::views::jobs::STOP_CONFIRMED,
        crate::views::jobs::stop_confirmed,
    )
    .hint("stop")
    .help("Stop the job the dialog asked about"),
    // bn-294t: `a` on a flow opens the scan dialog (`s` is the scope's).
    ActionDef::ui(crate::overlays::scan_dialog::OPEN, crate::overlays::scan_dialog::open)
        .keys(&[(FLOWS, "a")])
        .hint("scan")
        .help("Scan the selected flow's endpoint: choose the profile, points and methods, see the estimate, then confirm"),
    ActionDef::ui(
        crate::overlays::scan_dialog::ESTIMATE,
        crate::overlays::scan_dialog::estimate,
    )
    .hint("estimate")
    .help("Read the scan dialog's dry-run estimate again"),
    ActionDef::ui(
        crate::overlays::scan_dialog::ARRIVED,
        crate::overlays::scan_dialog::arrived,
    )
    .hint("scan")
    .help("Take in what a scan dialog worker read or ran"),
    ActionDef::ui(
        crate::overlays::scan_dialog::START,
        crate::overlays::scan_dialog::start,
    )
    .hint("scan")
    .help("Ask the engine for the scan the dialog describes (it asks for a yes first)"),
    ActionDef::ui(
        crate::shell::findings_count::REFRESHED,
        crate::shell::findings_count::refreshed,
    )
    .hint("findings")
    .help("Take in the findings count a worker read for the header"),

    // M6 (notes/m6-layout.md): TUI action registrations.
    // bn-2tug: Tour overlay and progress.
    ActionDef::ui(crate::overlays::tour::OPEN, crate::overlays::tour::open)
        .hint("tour")
        .help(crate::overlays::tour::OPEN_HELP),
    // bn-3ax5: every step in full, as a dialog.
    ActionDef::ui(crate::overlays::tour::READ, crate::overlays::tour::read)
        .hint("tour steps")
        .help(crate::overlays::tour::READ_HELP),
    ActionDef::ui(
        crate::overlays::tour::progress::REFRESHED,
        crate::overlays::tour::progress::refreshed,
    )
    .hint("tour")
    .help("Take in the tour evidence a worker read"),
    // bn-q1xx: WebSocket message pane and editor.
    ActionDef::ui("intercept.websocket", crate::overlays::intercept::switch_websocket)
        .keys(&[(INTERCEPT, "w")]).hint("websocket").help("Show the paused WebSocket messages"),
    ActionDef::ui("websocket.inject", crate::views::flows::websocket::inject)
        .keys(&[(FLOWS, "I")]).hint("inject").help("Open the WebSocket text injection editor"),
    ActionDef::ui("websocket.send", crate::overlays::websocket_intercept::send)
        .keys(&[(crate::overlays::websocket_intercept::CONTEXT, "Ctrl+s")])
        .hint("forward/send").help("Forward the paused WebSocket message or send the injected text"),
    ActionDef::ui("websocket.original", crate::overlays::websocket_intercept::reset)
        .keys(&[(crate::overlays::websocket_intercept::CONTEXT, "Ctrl+r")])
        .hint("original").help("Restore the original paused WebSocket payload"),
    ActionDef::ui("websocket.drop", crate::overlays::websocket_intercept::drop_message)
        .keys(&[(crate::overlays::websocket_intercept::CONTEXT, "Ctrl+d")])
        .hint("drop").help("Drop the paused WebSocket message"),
    ActionDef::ui("websocket.peer", crate::overlays::websocket_intercept::toggle_peer)
        .keys(&[(crate::overlays::websocket_intercept::CONTEXT, "Tab")])
        .hint("peer").help("Choose the client or server as the injection peer"),
    ActionDef::ui("websocket.help", crate::overlays::websocket_intercept::help)
        .keys(&[(crate::overlays::websocket_intercept::CONTEXT, "F1")])
        .hint("help").help("Show the WebSocket editor's keys"),
    ActionDef::ui("websocket.send-confirmed", crate::overlays::websocket_intercept::send_confirmed)
        .hint("send").help("Send the server-bound WebSocket message after confirmation"),
    // bn-3al9: Original/as-sent diff.
    // bn-3gnn: Confirm keys and status actions.

    // bn-1cq: quit behaviour.
    // bn-s1oc: a paused flow is a row of the table; Enter edits it. Last, so
    // a narrow footer drops it first.
    ActionDef::ui("intercept.edit-row", crate::views::flows::websocket::open_message)
        .keys(&[(FLOWS, "Enter")])
        .hint("edit paused")
        .help("Open the selected WebSocket message or edit the paused HTTP flow"),
    // bn-oy72: the session offer (save it with `c`, dismiss it with `X`).
    // Last, so a narrow footer drops it first.
    ActionDef::ui(
        crate::shell::session_offer::ACCEPT,
        crate::shell::session_offer::accept,
    )
    .keys(&[(FLOWS, "c")])
    .hint("save session")
    .help("Open the command that saves the offered login or token as a session (sessions capture)"),
    ActionDef::ui(
        crate::shell::session_offer::REFRESHED,
        crate::shell::session_offer::refreshed,
    )
    .hint("offer")
    .help("Take in the session offers a worker read"),
];

/// Registry commands the table names before their bone has merged.
///
/// `(command, bone)`. The table test accepts these and fails when one is
/// registered, so the entry is removed when the command lands.
pub const PENDING_COMMANDS: &[(&str, &str)] = &[];

/// Quit the program.
fn quit(app: &mut App) -> Cmd<Msg> {
    // bn-1cq: an owner TUI asks what is active before it leaves.
    super::quit::request(app)
}

/// A command action's result, as `update` receives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandDone {
    /// The action that started it.
    pub action: ActionId,
    /// What was sent.
    pub call: Call,
    /// The call's arguments with every selector (`@sel`) replaced by the id
    /// it named when the call was sent; `None` when one cannot be frozen
    /// (`@last`, `@-2`, or no selection). A scope refusal sends again only
    /// these (bn-e3up), never a selector read again later.
    pub frozen: Option<Value>,
    /// The registry's reply: the envelope the CLI would print, or the error
    /// with its exit code and `reason`.
    pub result: Result<Envelope, CommandError>,
}

/// Handles the messages of this module (called from `App::update`).
pub(super) fn update(app: &mut App, msg: Msg) -> Cmd<Msg> {
    match msg {
        Msg::Action(id) => run(app, id, false),
        Msg::ActionConfirmed(id) => run(app, id, true),
        Msg::CommandDone(done) => on_done(app, *done),
        Msg::Event(_)
        | Msg::Quit
        | Msg::QuitActive(_)
        | Msg::QuitChoice(_)
        | Msg::Confirmed(_)
        | Msg::Declined(_)
        | Msg::Line(_) => Cmd::None,
    }
}

/// Feeds a key to the keymap. `None` when no binding wanted it, so the key
/// belongs to the view with the focus.
pub(super) fn on_key(app: &mut App, key: Key) -> Option<Cmd<Msg>> {
    let now = Instant::now();
    // A chord that waited too long is dropped before this key counts.
    app.keymap.tick(now);
    let mut cmds = Vec::new();
    let mut taken = false;
    for dispatch in app.keymap.feed(key, now) {
        match dispatch {
            Dispatch::Action(id) => {
                taken = true;
                cmds.push(run(app, id, false));
            }
            Dispatch::Pending(_) => taken = true,
            Dispatch::Expired(_) | Dispatch::Unbound => {}
        }
    }
    taken.then(|| Cmd::Batch(cmds))
}

/// The stop key, whatever has the focus. `Some` when `event` is a key the
/// keymap binds globally to the `stop` action: it is the safety control, so
/// it runs even while an overlay or dialog is open, and the overlay stays
/// open. No other action is treated this way.
pub(super) fn stop_key(app: &mut App, event: &Event) -> Option<Cmd<Msg>> {
    let Event::Key(key) = event else { return None };
    (app.keymap.resolve(GLOBAL, *key) == Some(STOP)).then(|| run(app, STOP, false))
}

/// The id of the stop action.
pub const STOP: ActionId = "stop";

/// Runs the action `id`. `confirmed` is the person's yes to a destructive
/// command that asked for one.
fn run(app: &mut App, id: ActionId, confirmed: bool) -> Cmd<Msg> {
    let Some(def) = app.keymap.find(id) else {
        tracing::warn!("no action `{id}`");
        return Cmd::None;
    };
    match def.target {
        Target::Ui(handler) => handler(app),
        Target::Pending(bone) => {
            tracing::info!("{id}: not available yet ({bone} builds it)");
            Cmd::None
        }
        Target::Command { name, args } => match serde_json::from_str::<Value>(args) {
            Ok(args) => {
                let call = Call::new(name, args);
                run_call(app, id, if confirmed { call.confirmed() } else { call })
            }
            // The table test parses every command's arguments.
            Err(e) => {
                tracing::error!("{id}: arguments are not JSON: {e}");
                Cmd::None
            }
        },
    }
}

/// Sends `call` to the app's command client on a worker thread; the reply
/// comes back as [`Msg::CommandDone`] with `action` as its tag. For the `:`
/// line and the palette as well as keys.
#[must_use]
pub fn run_call(app: &App, action: ActionId, call: Call) -> Cmd<Msg> {
    let frozen = crate::overlays::scope::freeze(app, &call.command, &call.args);
    let Some(client) = app.client.clone() else {
        let result = Err(CommandError::system(
            "no-engine",
            "no engine is connected, so there is nothing to send the command to",
        )
        .with_fix("teapot proxy start"));
        return Cmd::Msg(Msg::CommandDone(Box::new(CommandDone {
            action,
            call,
            frozen,
            result,
        })));
    };
    // bn-e3up: what goes out is the frozen call, the ids its selectors named
    // now, never `@sel` read again by the engine when the worker gets to it
    // (the selection may have moved by then). The retry sends the same ids.
    let wire = with_args(&call, frozen.as_ref());
    Cmd::task(move || {
        let result = client.call(&wire);
        Msg::CommandDone(Box::new(CommandDone {
            action,
            call,
            frozen,
            result,
        }))
    })
}

/// bn-e3up: the call a confirmation's yes may send, or why there is none.
///
/// What goes out is this client's own call (its `@sel` frozen to the selected
/// id), with the flows the engine said its selectors named when it asked
/// (`resolved-call`: `@last`, `@-n` and `@sel:<client>` as of then) put in.
/// An entry is taken only for an argument the command declares as a flow
/// selector, at a place that holds the selector as typed, with a plain flow
/// id; anything else is a refusal. A call that still holds a selector after
/// that has no yes: it would name something that moves while the prompt is
/// open.
pub(crate) fn confirmable(done: &CommandDone, error: &CommandError) -> Result<Call, String> {
    let moving = || {
        let words = done.call.command.replace('.', " ");
        format!(
            "`{words}` names a moving selector (@last, @-n or another client's @sel), so it is not run from a prompt: give a flow id, as `{words} <id>`"
        )
    };
    let mut args = done
        .frozen
        .clone()
        .unwrap_or_else(|| done.call.args.clone());
    let advice = error
        .advice()
        .iter()
        .find(|a| a.kind == teapot_api::registry::RESOLVED_CALL);
    if let Some(advice) = advice {
        let replaced: Vec<teapot_api::registry::Replacement> =
            serde_json::from_str(&advice.message).map_err(|_| moving())?;
        let declared = teapot_api::commands::clients::selector_args(&done.call.command);
        for r in &replaced {
            if !declared.iter().any(|(name, _)| *name == r.arg) || r.id == 0 {
                return Err(moving());
            }
            let slot = args.get_mut(&r.arg).ok_or_else(moving)?;
            let text = match (slot, r.item) {
                (Value::String(text), None) => text,
                (Value::Array(items), Some(item)) => match items.get_mut(item) {
                    Some(Value::String(text)) => text,
                    _ => return Err(moving()),
                },
                _ => return Err(moving()),
            };
            *text = put(text, r.part, &r.typed, r.id).ok_or_else(moving)?;
        }
    }
    if holds_selector(&done.call.command, &args) {
        return Err(moving());
    }
    Ok(Call::new(done.call.command.clone(), args).confirmed())
}

/// `text` with the selector `typed` at `part` of its comma list (or all of
/// it) replaced by flow `id`; `None` when it does not hold `typed` there.
fn put(text: &str, part: Option<usize>, typed: &str, id: u64) -> Option<String> {
    match part {
        None => (text.trim() == typed).then(|| id.to_string()),
        Some(at) => {
            let mut parts: Vec<String> = text.split(',').map(str::to_owned).collect();
            let found = parts.get_mut(at).filter(|p| p.trim() == typed)?;
            *found = id.to_string();
            Some(parts.join(","))
        }
    }
}

/// Whether an argument `command` declares as a flow selector holds one in
/// `args` (`@sel`, `@last`, `@-2`, `@sel:tui-2`, alone or as a part of a
/// comma list). Any other argument is content, whatever it says.
fn holds_selector(command: &str, args: &Value) -> bool {
    let declared = teapot_api::commands::clients::selector_args(command);
    let is_selector = |part: &str| {
        part == "@last"
            || part == "@sel"
            || part.starts_with("@sel:")
            || part
                .strip_prefix("@-")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    let holds = |value: &Value| match value {
        Value::String(text) => text.split(',').map(str::trim).any(is_selector),
        Value::Array(items) => items.iter().any(|item| {
            item.as_str()
                .is_some_and(|text| text.split(',').map(str::trim).any(is_selector))
        }),
        _ => false,
    };
    args.as_object().is_some_and(|map| {
        declared
            .iter()
            .any(|(name, _)| map.get(*name).is_some_and(holds))
    })
}

/// `call` with `args` in place of its own, when there are any.
pub(crate) fn with_args(call: &Call, args: Option<&Value>) -> Call {
    args.map_or_else(
        || call.clone(),
        |args| Call {
            args: args.clone(),
            ..call.clone()
        },
    )
}

/// The question of the confirm dialog for `command` (bn-2e30): what will
/// run, with the command's own summary, and why it asks, in the TUI's words:
/// never the CLI's "confirm it with --yes", and "destructive" only for a
/// command that declares itself so. A script command at level 2 only by
/// default says it did not declare what it changes.
pub(crate) fn run_question(app: &App, call: &Call, error: &CommandError) -> String {
    let command = call.command.as_str();
    let words = command.replace('.', " ");
    let info = app.catalog().get(command).cloned();
    let summary = info
        .as_ref()
        .map(|i| i.spec().summary.trim().trim_end_matches('.').to_owned())
        .filter(|s| !s.is_empty());
    let mut text = format!("Run `{words}`");
    if let Some(summary) = summary {
        text = format!("{text} ({summary})");
    }
    text.push('?');
    let script = app
        .scripts()
        .commands()
        .into_iter()
        .find(|c| c.name == command);
    let why = match script {
        Some(c) if !c.level_declared => format!(
            "This script command did not declare what it changes (script `{}`).",
            c.script
        ),
        Some(c) => format!("Script `{}` declares it destructive.", c.script),
        None => "It is destructive.".to_owned(),
    };
    // bn-29ty: what the command will send, in its own words (the registry's
    // `confirm_detail`, carried as the `will-do` advice of the refusal), and
    // as which session. Target text is escaped and cut.
    let detail = error
        .advice()
        .iter()
        .find(|a| a.kind == WILL_DO)
        .map(|a| bounded(&a.message, DETAIL_CHARS))
        .filter(|d| !d.is_empty());
    let mut out = format!("{text} {why}");
    if let Some(detail) = detail {
        out = format!("{out} What it sends: {}.", detail.trim_end_matches('.'));
    }
    if let Some(session) = sent_as(call) {
        out.push(' ');
        out.push_str(&session);
    }
    out
}

/// Longest `will-do` text a confirm dialog shows.
const DETAIL_CHARS: usize = 400;

/// `text` escaped and cut to `n` characters.
fn bounded(text: &str, n: usize) -> String {
    crate::render_backend::grid::fit(text, n, None)
        .trim_end()
        .to_owned()
}

/// Which session a call sends as, in words: its `session` argument, else the
/// project default.
fn sent_as(call: &Call) -> Option<String> {
    let takes_session = call
        .args
        .as_object()
        .is_some_and(|a| a.contains_key("session"))
        || SESSION_COMMANDS.contains(&call.command.as_str());
    if !takes_session {
        return None;
    }
    Some(match call.args["session"].as_str() {
        Some("anon") => "Sent as anon (no credentials).".to_owned(),
        Some("none") => "Sent with no session.".to_owned(),
        Some(name) => format!("Sent as session {}.", bounded(name, 64)),
        None => {
            "Sent as the project default session, or with none if there is no default.".to_owned()
        }
    })
}

/// Commands that send as a session and so are asked about it even when the
/// call names none.
const SESSION_COMMANDS: &[&str] = &["macros.verify", "macros.run", "crawl.start"];

/// A command finished. A destructive command that wants a yes is asked
/// again with a confirm dialog; everything else is kept for the shell
/// (`App::last_command`) and logged.
fn on_done(app: &mut App, done: CommandDone) -> Cmd<Msg> {
    // bn-3p7w: a command that may have changed sessions or macros has the
    // Sessions view read them again (nothing ran when it asks for a yes).
    let reread = if done
        .result
        .as_ref()
        .is_err_and(|e| e.reason() == reason::CONFIRMATION_REQUIRED)
    {
        Cmd::None
    } else {
        crate::views::sessions::command_done(app, &done.call.command)
    };
    // bn-fh0: a `:` line's reply opens the result overlay, or asks first.
    if done.action == crate::overlays::command_line::RUN
        && crate::overlays::result::on_done(app, &done)
    {
        return reread;
    }
    if let Err(error) = &done.result
        && error.reason() == reason::CONFIRMATION_REQUIRED
        && done.call.confirmation == Confirmation::None
    {
        let title = app.keymap.find(done.action).map_or("Confirm", |d| d.help);
        let question = run_question(app, &done.call, error);
        // bn-e3up: the yes confirms this very call, not the action rebuilt
        // from the selection when the answer comes: the ids its selectors
        // named when it was sent (`frozen`), so a selection that moved
        // since never changes what is sent.
        let confirmed = match confirmable(&done, error) {
            Ok(call) => call,
            Err(why) => {
                app.show_result(crate::render_backend::Role::Error, &why);
                return Cmd::None;
            }
        };
        let action = done.action;
        app.confirm_then(title, question, ("Run", "Cancel"), move |app| {
            run_call(app, action, confirmed)
        });
        return Cmd::None;
    }
    // bn-e3up: a send refused for scope (a replay, a macro run, the `:` line,
    // the palette) asks "Add <host> to scope and send?"; yes sends the same
    // call once more, with the ids its selectors named the first time and
    // without the earlier confirmation, so a command that asked for a yes
    // asks again. A call whose selector cannot be frozen only adds the host.
    // The refusal itself shows as it always did.
    if let Err(error) = &done.result {
        let action = done.action;
        let command = done.call.command.clone();
        let retry = done
            .frozen
            .clone()
            .filter(|_| crate::overlays::scope::proves_nothing_sent(error))
            .map(|args| {
                let call = Call::new(command, args);
                let run: crate::overlays::scope::RetryFn = Box::new(move |app| {
                    if action == crate::overlays::command_line::RUN {
                        crate::overlays::command_line::on_request(
                            app,
                            crate::overlays::command_line::Request::Run(call),
                        )
                    } else {
                        run_call(app, action, call)
                    }
                });
                run
            });
        // bn-2zg9: a send its host's runtime override refused asks "Clear
        // the override?"; yes runs `upstream.override.clear` and nothing else.
        if !crate::overlays::scope::offer_retry(app, error, retry) {
            crate::overlays::override_offer::offer(app, error);
        }
    }
    match &done.result {
        Ok(_) => tracing::info!("{}: done", done.call.command),
        Err(e) => tracing::warn!("{}: {} ({})", done.call.command, e.message(), e.reason()),
    }
    // bn-2kd: show it as a toast; bn-fh0: the result overlay for `:` (above).
    // bn-2to: a scope change goes on to refresh the table's scope.
    let next = crate::overlays::scope::on_done(app, &done);
    app.last_command = Some(done);
    Cmd::Batch(vec![reread, next])
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use teapot_api::commands::ALL;

    use super::*;
    use crate::app::keymap::Keymap;
    use crate::render_backend::keys::Chord;

    fn is_dotted_lower(id: &str) -> bool {
        !id.is_empty()
            && id.split('.').all(|part| {
                !part.is_empty()
                    && part
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            })
    }

    #[test]
    fn ids_are_unique_dotted_lower_case_and_every_action_has_its_texts() {
        let mut seen = BTreeSet::new();
        for def in ACTIONS {
            assert!(is_dotted_lower(def.id), "bad id {:?}", def.id);
            assert!(seen.insert(def.id), "duplicate id {}", def.id);
            assert!(!def.hint.is_empty(), "{} has no hint", def.id);
            assert!(!def.help.is_empty(), "{} has no help", def.id);
            assert!(
                def.keys.is_empty() || !def.help.is_empty(),
                "a bound key needs a label"
            );
        }
    }

    #[test]
    fn default_chords_parse_and_no_two_actions_share_a_chord_in_one_context() {
        let mut seen = BTreeSet::new();
        for def in ACTIONS {
            for (context, text) in def.keys {
                let chord = Chord::parse(text).unwrap_or_else(|e| panic!("{}: {e}", def.id));
                assert!(
                    seen.insert((*context, chord.to_string())),
                    "{} binds {text} in {context:?}, which another action already has",
                    def.id
                );
            }
        }
    }

    #[test]
    fn every_command_action_names_a_registered_command_with_json_object_args() {
        let registered: BTreeSet<&str> = ALL
            .iter()
            .map(|describe| describe().expect("a command describes itself").name())
            .collect();
        for def in ACTIONS {
            let Target::Command { name, args } = def.target else {
                continue;
            };
            let value: Value =
                serde_json::from_str(args).unwrap_or_else(|e| panic!("{}: {e}", def.id));
            assert!(value.is_object(), "{}: args must be a JSON object", def.id);
            let pending = PENDING_COMMANDS.iter().find(|(n, _)| *n == name);
            match (registered.contains(name), pending) {
                (true, None) | (false, Some(_)) => {}
                (true, Some((_, bone))) => panic!(
                    "{name} is registered now: remove it from PENDING_COMMANDS (it waited for {bone})"
                ),
                (false, None) => panic!("{}: `{name}` is not a registry command", def.id),
            }
        }
    }

    #[test]
    fn every_default_key_resolves_to_its_action_in_its_context() {
        let mut keymap = Keymap::defaults(ACTIONS);
        let now = Instant::now();
        for def in ACTIONS {
            for (context, text) in def.keys {
                let keys = Chord::parse(text).expect("chord").keys();
                let active: Vec<&str> = if context.is_empty() {
                    Vec::new()
                } else {
                    vec![*context]
                };
                keymap.keys_mut().set_active(&active);
                let mut last = Vec::new();
                for key in keys {
                    last = keymap.feed(key, now);
                }
                assert_eq!(last, [Dispatch::Action(def.id)], "{text} in {context:?}");
            }
        }
    }
}
