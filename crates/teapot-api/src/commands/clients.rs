//! Attached clients (plan 5.1, 10.4): `clients attach|select|list`, and the
//! `@sel` binding the CLI and the TUI share.
//!
//! A TUI registers with the engine by holding `clients attach` open on one
//! connection: the first item gives it a client ID (`tui-1`), and the
//! registration lasts as long as the request does, so a TUI that quits, is
//! killed or loses its connection is gone from the list at once. It
//! publishes its selection with `clients select`. `clients list` shows who is
//! attached and what each has selected.
//!
//! `@sel` in a flow selector is resolved by the engine when the command is
//! accepted (`teapot_engine::commands::clients`), including each entry in
//! documented comma-separated flow ID lists: with one TUI
//! attached it is that TUI's selection; with several it is refused with
//! the list, unless the caller named the client, which is `@sel:<client>`
//! ([`bind_selection`]: the CLI's `--client`, and every TUI for its own
//! commands). The reply carries a `selector-resolved` advice naming the
//! flow ID and the client.
//!
//! These commands change nothing durable (no project file, no proxy
//! behaviour, nothing the policy lock guards): attaching and selecting are
//! presence, like a cursor, so they are not mutating and are not audited.
//! The commands that act on `@sel` are, with the resolved flow ID in their
//! audit row.
//!
//! Provisional (notes/m2-layout.md): kept as registry commands rather than
//! socket frames, so the CLI can do everything the TUI does.
//!
//! Owner: bn-1nb.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use std::collections::BTreeMap;
use std::sync::OnceLock;

use crate::registry::{ArgHint, Command, CommandSpec, Example, NoArgs, SelectorKind, Streaming};

/// `clients attach`.
pub const ATTACH: &str = "clients.attach";
/// `clients select`.
pub const SELECT: &str = "clients.select";
/// `clients list`.
pub const LIST: &str = "clients.list";

/// The selector for the TUI's selection.
pub const SEL: &str = "@sel";

/// The most bytes of a client ID.
pub const MAX_CLIENT_ID: usize = 32;

/// Whether `id` can be a client ID: 1 to [`MAX_CLIENT_ID`] ASCII letters,
/// digits and `-`. The engine gives out `tui-<n>`.
#[must_use]
pub fn valid_client_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_CLIENT_ID
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// What a string argument says about `@sel`.
///
/// `None` when it is not `@sel`; `Some(None)` for a bare `@sel`;
/// `Some(Some(client))` for `@sel:<client>`. Only a whole value is a
/// selector: `1,@sel` and text that mentions `@sel` are left alone.
#[must_use]
pub fn sel_target(value: &str) -> Option<Option<&str>> {
    if value == SEL {
        return Some(None);
    }
    value
        .strip_prefix("@sel:")
        .filter(|c| valid_client_id(c))
        .map(Some)
}

/// The arguments of `command` that take flow selectors, with their kind.
///
/// Those its declaration marks ([`ArgHint::flow`], [`ArgHint::flow_list`]).
/// Nothing is guessed from a name or a value: an argument that is not marked
/// takes no selector, whatever its text.
#[must_use]
pub fn selector_args(command: &str) -> Vec<(&'static str, SelectorKind)> {
    static TABLE: OnceLock<BTreeMap<&'static str, Vec<(&'static str, SelectorKind)>>> =
        OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut table = BTreeMap::new();
        for describe in super::ALL {
            let Ok(info) = describe() else { continue };
            let marked: Vec<_> = info
                .spec()
                .args
                .iter()
                .filter_map(|a| a.selector.map(|kind| (a.name, kind)))
                .collect();
            if !marked.is_empty() {
                table.insert(info.spec().name, marked);
            }
        }
        table
    });
    table.get(command).cloned().unwrap_or_default()
}

/// The fields whose argument grammar is a comma-separated flow ID list.
#[must_use]
pub fn comma_flow_id_fields(command: &str) -> Vec<&'static str> {
    selector_args(command)
        .into_iter()
        .filter(|(_, kind)| *kind == SelectorKind::FlowList)
        .map(|(name, _)| name)
        .collect()
}

/// Every string argument that can contain a selector.
///
/// The strings and string array entries of the arguments `command` declares as flow selectors, with
/// comma-separated expansion only for those declared as lists. Every other
/// argument is left out.
pub fn selector_values<'a>(
    args: &'a mut Value,
    command: &str,
) -> impl Iterator<Item = &'a mut String> + 'a {
    let declared = selector_args(command);
    let mut values = Vec::new();
    if let Value::Object(map) = args {
        for (name, value) in map {
            let Some(kind) = declared
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, kind)| *kind)
            else {
                continue;
            };
            let is_list = kind == SelectorKind::FlowList;
            let takes = |s: &str| {
                sel_target(s).is_some()
                    || (is_list
                        && s.contains(',')
                        && s.split(',').any(|part| sel_target(part.trim()).is_some()))
            };
            match value {
                Value::String(s) if takes(s) => values.push(s),
                Value::Array(items) => {
                    values.extend(items.iter_mut().filter_map(|item| match item {
                        Value::String(s) if takes(s) => Some(s),
                        _ => None,
                    }));
                }
                _ => {}
            }
        }
    }
    values.into_iter()
}

/// Makes every bare `@sel` in selector arguments name `client`
/// (`@sel:<client>`).
///
/// This is used for the CLI's `--client` and a TUI's own commands.
/// Comma-separated ID lists are handled according to their command schema.
/// Returns the number of arguments bound. A selector that already names a
/// client is left as it is.
pub fn bind_selection(args: &mut Value, command: &str, client: &str) -> usize {
    let mut bound = 0;
    for value in selector_values(args, command) {
        if value == SEL {
            *value = format!("{SEL}:{client}");
            bound += 1;
        } else if value.contains(',') {
            let mut changed = false;
            let rewritten = value
                .split(',')
                .map(|part| {
                    let trimmed = part.trim();
                    if trimmed == SEL {
                        changed = true;
                        let leading = part.len() - part.trim_start().len();
                        format!(
                            "{}{SEL}:{client}{}",
                            &part[..leading],
                            &part[part.trim_end().len()..]
                        )
                    } else {
                        part.to_owned()
                    }
                })
                .collect::<Vec<_>>()
                .join(",");
            if changed {
                *value = rewritten;
                bound += 1;
            }
        }
    }
    bound
}

/// The first item of `clients attach`: this connection's client ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Attached {
    /// The client ID (`tui-1`), for `clients select` and `--client`.
    pub client: String,
}

/// How `clients attach` ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Detached {
    /// The client ID that was given out.
    pub client: String,
    /// `engine-stopped` (the request ends with the engine; a closed
    /// connection ends it with no reply).
    pub ended: String,
}

/// `teapot clients attach`: register as an attached TUI until the request
/// ends.
#[derive(Debug)]
pub struct ClientsAttach;

impl Command for ClientsAttach {
    type Args = NoArgs;
    type Output = Detached;
    const SPEC: CommandSpec = CommandSpec::new(
        ATTACH,
        "Register as an attached TUI for as long as this request runs",
        "detached",
    )
    .needs_engine("registers a TUI with the running engine")
    .about(
        "What a TUI does when it starts: the first item is the client ID the engine gave \
         this connection (tui-1), and the client stays in `teapot clients list` until the \
         request ends, when the connection closes or the engine stops. Publish the selection \
         with `teapot clients select`. Changes nothing that is kept; needs a running engine.",
    )
    .examples(&[Example::new(
        "Attach, as a TUI does (runs until interrupted)",
        "teapot clients attach --json",
    )])
    .workflow(&[
        Example::new("Hold the registration open", "teapot clients attach --json")
            .output(r#"{"client":"tui-1"}"#),
        Example::new(
            "Publish a selection",
            "teapot clients select tui-1 --flow 12",
        ),
        Example::new("Act on it", "teapot flows show @sel"),
    ]);
}

impl Streaming for ClientsAttach {
    type Item = Attached;
}

/// Arguments of `teapot clients select`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ClientsSelectArgs {
    /// The client ID `clients attach` gave out (`tui-1`).
    pub id: String,
    /// The selected flow ID; leave it out when nothing is selected.
    #[serde(default)]
    pub flow: Option<u64>,
}

/// The result of `teapot clients select`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Selected {
    /// The client.
    pub client: String,
    /// Its selection now.
    pub flow: Option<u64>,
}

/// `teapot clients select`: publish an attached client's selection.
#[derive(Debug)]
pub struct ClientsSelect;

impl Command for ClientsSelect {
    type Args = ClientsSelectArgs;
    type Output = Selected;
    const SPEC: CommandSpec = CommandSpec::new(
        SELECT,
        "Publish an attached client's selection, for @sel",
        "selected",
    )
    .needs_engine("talks to the TUIs attached to the running engine")
    .about(
        "Sets what `@sel` means for the client: the flow the TUI has selected, or nothing. \
         The client must be attached (`teapot clients list`). The flow ID is taken as given; \
         a command that acts on @sel checks it. Changes nothing that is kept; needs a running \
         engine.",
    )
    .args(&[
        ArgHint::positional("id").value_name("CLIENT"),
        ArgHint::flag("flow").value_name("ID"),
    ])
    .examples(&[
        Example::new(
            "tui-1 has flow 12 selected",
            "teapot clients select tui-1 --flow 12",
        ),
        Example::new("tui-1 has nothing selected", "teapot clients select tui-1"),
    ])
    .workflow(&[
        Example::new("Who is attached", "teapot clients list --json"),
        Example::new(
            "Select for one",
            "teapot clients select tui-1 --flow 12 --json",
        )
        .output(r#"{"selected":{"client":"tui-1","flow":12},"advice":[]}"#),
    ]);
}

/// One attached client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientInfo {
    /// The client ID.
    pub client: String,
    /// The flow it has selected, if any.
    pub selection: Option<u64>,
    /// When it attached, RFC 3339, from the engine's clock.
    pub attached_at: String,
}

/// `teapot clients list`: the attached clients and their selections.
#[derive(Debug)]
pub struct ClientsList;

impl Command for ClientsList {
    type Args = NoArgs;
    type Output = Vec<ClientInfo>;
    const SPEC: CommandSpec = CommandSpec::new(
        LIST,
        "List the attached TUIs and what each has selected",
        "clients",
    )
    .about(
        "Every client holding `clients attach` open, oldest first, with the flow it has \
         selected. `@sel` works in single-flow selectors and comma-separated flow ID lists. \
         With one TUI attached it is that TUI's selection; with several, name one \
         with `--client` (`teapot flows show @sel --client tui-2`). With no engine running \
         the list is empty.",
    )
    .columns(&["client", "selection", "attached_at"])
    .examples(&[
        Example::new("Who is attached", "teapot clients list"),
        Example::new("As JSON", "teapot clients list --json"),
    ])
    .workflow(&[
        Example::new("Who is attached", "teapot clients list --json").output(
            r#"{"clients":[{"client":"tui-1","selection":12,"attached_at":"2026-11-20T10:00:00Z"}],"advice":[]}"#,
        ),
        Example::new("Use one TUI's selection", "teapot flows show @sel --client tui-1"),
    ]);
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn only_whole_values_are_selectors() {
        assert_eq!(sel_target("@sel"), Some(None));
        assert_eq!(sel_target("@sel:tui-2"), Some(Some("tui-2")));
        for not in [
            "@sel:",
            "@sel:a b",
            "@sel:x\u{1b}",
            "1,@sel",
            "see @sel",
            "@SEL",
            "",
        ] {
            assert_eq!(sel_target(not), None, "{not:?}");
        }
        let long = format!("@sel:{}", "a".repeat(MAX_CLIENT_ID + 1));
        assert_eq!(sel_target(&long), None);
    }

    #[test]
    fn binding_names_the_client_once() {
        // Only the declared selector argument (`flows`) is bound; a field of
        // another name, whatever it says, is content.
        let mut args = json!({
            "flow": "@sel",
            "flows": ["1", "@sel", "@sel:tui-9"],
            "text": "about @sel",
            "n": 3,
        });
        assert_eq!(bind_selection(&mut args, "flows.export", "tui-1"), 1);
        assert_eq!(
            args,
            json!({
                "flow": "@sel",
                "flows": ["1", "@sel:tui-1", "@sel:tui-9"],
                "text": "about @sel",
                "n": 3,
            })
        );
        assert_eq!(bind_selection(&mut args, "flows.export", "tui-1"), 0);
        let mut show = json!({"flow": "@sel"});
        assert_eq!(bind_selection(&mut show, "flows.show", "tui-1"), 1);
        assert_eq!(show, json!({"flow": "@sel:tui-1"}));
    }

    #[test]
    fn binding_handles_only_documented_comma_id_lists() {
        let mut args = json!({
            "target": "12, @sel, @sel:tui-9",
            "text": "12, @sel",
        });
        assert_eq!(bind_selection(&mut args, "flows.tag", "tui-1"), 1);
        assert_eq!(
            args,
            json!({
                "target": "12, @sel:tui-1, @sel:tui-9",
                "text": "12, @sel",
            })
        );
    }

    /// bn-e3up: the arguments that take flow selectors, by declaration. A
    /// command that gains one shows here as a change to this table.
    #[test]
    fn the_selector_arguments_are_the_declared_ones() {
        let mut found = Vec::new();
        for describe in crate::commands::ALL {
            let info = describe().expect("a valid declaration");
            for arg in info.spec().args {
                if let Some(kind) = arg.selector {
                    found.push(format!("{}.{} {kind:?}", info.name(), arg.name));
                }
            }
        }
        found.sort();
        assert_eq!(
            found,
            [
                "flows.delete.target FlowList",
                "flows.diff.a Flow",
                "flows.diff.b Flow",
                "flows.export.flows Flow",
                "flows.minimise.flow Flow",
                "flows.note.flow Flow",
                "flows.race.flow Flow",
                "flows.race.with Flow",
                "flows.replay.flow Flow",
                "flows.show.flow Flow",
                "flows.tag.target FlowList",
                "flows.ws.list.flow Flow",
                "flows.ws.send.flow Flow",
                "flows.ws.show.flow Flow",
                "fuzz.start.target Flow",
                "macros.check.again FlowList",
                "macros.check.flows FlowList",
                "macros.check.from FlowList",
                "macros.create.from FlowList",
                "oob.mint.flow Flow",
                "params.discover.flow Flow",
                "scan.start.target Flow",
                "sessions.capture.from Flow",
                "token.attack.flow Flow",
                "token.crack.from Flow",
                "token.decode.from Flow",
                "token.edit.apply Flow",
                "token.edit.from Flow",
                "token.sign.apply Flow",
                "token.sign.from Flow",
            ]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
        );
    }
}
