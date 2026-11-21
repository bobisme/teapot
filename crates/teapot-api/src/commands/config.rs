//! `config list|get|set|unset|path|reload` arguments and results.
//!
//! Owner: bn-lxs.
//!
//! `config.toml` holds what a person declares and might commit, never secrets
//! (plan 6.6). Keys are dotted paths: the first part is a section (`proxy`),
//! the rest a setting in it (`proxy.port`). A key no section knows is
//! refused with the nearest valid key; a value is checked by the section's
//! own type. `config set` and `config unset` rewrite the file atomically.
//!
//! `config list` is the plan's name for what some tools call `show`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::registry::{ArgHint, Command, CommandSpec, Example, NoArgs, Secret};

/// One setting that is present in `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Setting {
    /// The dotted key, such as `proxy.port`.
    pub key: String,
    /// Its value as JSON (strings, numbers, booleans, lists).
    pub value: Value,
}

/// `teapot config list`: every setting in `config.toml`.
#[derive(Debug)]
pub struct ConfigList;

impl Command for ConfigList {
    type Args = NoArgs;
    type Output = Vec<Setting>;
    const SPEC: CommandSpec = CommandSpec::new(
        "config.list",
        "List the settings in config.toml",
        "settings",
    )
    .about(
        "Shows only what the project's config.toml declares; a setting left at its \
         default is not listed. Read-only; works with no engine running.",
    )
    .examples(&[
        Example::new("Every declared setting", "teapot config list"),
        Example::new("The same as JSON", "teapot config list --json"),
    ])
    .workflow(&[
        Example::new("See what is declared", "teapot config list --json"),
        Example::new("Change one", "teapot config set proxy.port 8080"),
        Example::new("Check it took", "teapot config get proxy.port"),
    ]);
}

/// One key `config.toml` accepts (bn-3pxd).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConfigKeyInfo {
    /// The dotted key, such as `proxy.port`. A key of a list of tables is
    /// `rules[].name`; `hosts.<name>` stands for any pinned name.
    pub key: String,
    /// `integer`, `boolean`, `string`, `path`, `address`, `string-list`,
    /// `table-list`, `map`, or `enum:a|b|c` with the allowed words.
    #[serde(rename = "type")]
    pub ty: String,
    /// The default, as the TOML text you would write; null when the key has
    /// none (the help says what an unset key does).
    pub default: Option<String>,
    /// The least allowed value of an integer, inclusive; null for no least.
    pub min: Option<u64>,
    /// The largest allowed value of an integer, inclusive; null for no
    /// largest.
    pub max: Option<u64>,
    /// When a change made in config.toml (`config set`, `config unset` or a
    /// hand edit) takes effect: `at-start` (restart the engine), `on-reload`
    /// or `at-once`. Every key is `at-start` today.
    pub applies: String,
    /// What the key does, with its unit.
    pub help: String,
    /// The command that changes this setting in a running engine at once and
    /// writes the file (`teapot scope add`); null when there is none.
    pub change_with: Option<String>,
}

/// Arguments of `teapot config keys`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ConfigKeysArgs {
    /// Only the keys that match: a word that appears in the key (`lua`,
    /// `timeout`), or a pattern with `*` for any run of characters
    /// (`proxy.*-secs`). Case does not matter. Omit it for every key.
    #[serde(default)]
    pub pattern: Option<String>,
}

/// `teapot config keys [PATTERN]`: every key `config.toml` accepts.
#[derive(Debug)]
pub struct ConfigKeys;

impl Command for ConfigKeys {
    type Args = ConfigKeysArgs;
    type Output = Vec<ConfigKeyInfo>;
    const SPEC: CommandSpec = CommandSpec::new(
        "config.keys",
        "List every config key with its type, default, range and when it takes effect",
        "key",
    )
    .about(
        "Lists what config.toml accepts, whether or not it is set: `config list` shows only \
         what is set. Each row has the key, its type, its default as the TOML text you \
         would write, the least and largest value of an integer, when a change made in \
         config.toml takes effect (`applies`: today always `at-start`, restart the engine), \
         what it does, and `change_with`: the command that changes it in a running engine at \
         once and writes the file, such as `teapot scope add` (empty when there is none). The list is read from the same types the engine loads the file \
         with, so it cannot drift from them. Read-only; works with no engine running.",
    )
    .args(&[ArgHint::positional("pattern").value_name("PATTERN")])
    .columns(&["key", "type", "default", "min", "max", "applies", "change_with", "help"])
    .examples(&[
        Example::new("Every key", "teapot config keys"),
        Example::new("The Lua limits", "teapot config keys lua"),
        Example::new(
            "Every timeout in seconds",
            "teapot config keys 'proxy.*-secs'",
        ),
        Example::new("The same as JSON", "teapot config keys lua --json"),
    ])
    .workflow(&[
        Example::new(
            "Find the key and its range",
            "teapot config keys timeout --json",
        ),
        Example::new("Set it", "teapot config set proxy.idle-timeout-secs 120"),
        Example::new(
            "Check what is set against the defaults",
            "teapot config list",
        ),
    ]);
}

/// Arguments of `teapot config get`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ConfigGetArgs {
    /// The dotted key, such as `proxy.port`.
    pub key: String,
}

/// The value of one key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SettingValue {
    /// The dotted key.
    pub key: String,
    /// The value, or null when the key is not set (its default applies).
    pub value: Option<Value>,
    /// Whether `config.toml` sets it.
    pub set: bool,
}

/// `teapot config get <key>`.
#[derive(Debug)]
pub struct ConfigGet;

impl Command for ConfigGet {
    type Args = ConfigGetArgs;
    type Output = SettingValue;
    const SPEC: CommandSpec = CommandSpec::new("config.get", "Show one setting", "setting")
        .about(
            "A key that is valid but not set reports `set: false` and a null value. A key \
         that no section has is an error that names the nearest valid key.",
        )
        .args(&[ArgHint::positional("key").value_name("KEY")])
        .examples(&[Example::new("One setting", "teapot config get proxy.port")])
        .workflow(&[
            Example::new("List first if unsure of the key", "teapot config list"),
            Example::new("Read it", "teapot config get proxy.port --json"),
        ]);
}

/// Arguments of `teapot config set`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ConfigSetArgs {
    /// The dotted key, such as `proxy.port`.
    pub key: String,
    /// The value, as TOML (`8080`, `true`, `["a", "b"]`) or plain text. Kept
    /// out of the audit log: a secret pasted here must not be recorded.
    pub value: Secret<String>,
    /// Check the change and show it without writing the file.
    #[serde(default)]
    pub dry_run: bool,
}

/// What a change did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SettingChange {
    /// The dotted key.
    pub key: String,
    /// The value now, or null after an unset.
    pub value: Option<Value>,
    /// The value before, or null if it was not set.
    pub previous: Option<Value>,
    /// Whether the file was written (false for a dry run or no change).
    pub saved: bool,
    /// The file.
    pub path: String,
}

/// `teapot config set <key> <value>`.
#[derive(Debug)]
pub struct ConfigSet;

impl Command for ConfigSet {
    type Args = ConfigSetArgs;
    type Output = SettingChange;
    const SPEC: CommandSpec =
        CommandSpec::new("config.set", "Set one setting in config.toml", "setting")
            .about(
                "Rewrites config.toml atomically, keeping your comments, after the owning \
         section has checked the value. Never put a credential here: config.toml is \
         meant to be committed, and keys that name a secret are refused. Policy keys \
         are refused while the engine's policy is locked.",
            )
            .mutating()
            .offline()
            .args(&[
                ArgHint::positional("key").value_name("KEY"),
                ArgHint::positional("value").value_name("VALUE"),
            ])
            .examples(&[
                Example::new("A text setting", "teapot config set proxy.port 8080"),
                Example::new(
                    "Preview a change",
                    "teapot config set proxy.port 9090 --dry-run",
                ),
            ])
            .workflow(&[
                Example::new(
                    "Find the key, its type and its range",
                    "teapot config keys timeout",
                ),
                Example::new("Look at what is set", "teapot config list"),
                Example::new("Change it", "teapot config set proxy.port 8080 --json"),
                Example::new(
                    "Check the file (an engine applies it at its next start)",
                    "teapot config reload",
                ),
            ]);
}

/// Arguments of `teapot config unset`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ConfigUnsetArgs {
    /// The dotted key.
    pub key: String,
    /// Check the change and show it without writing the file.
    #[serde(default)]
    pub dry_run: bool,
}

/// `teapot config unset <key>`.
#[derive(Debug)]
pub struct ConfigUnset;

impl Command for ConfigUnset {
    type Args = ConfigUnsetArgs;
    type Output = SettingChange;
    const SPEC: CommandSpec = CommandSpec::new(
        "config.unset",
        "Remove one setting from config.toml",
        "setting",
    )
    .about("The setting takes its default again. Unsetting a key that is not set changes nothing.")
    .mutating()
    .offline()
    .args(&[ArgHint::positional("key").value_name("KEY")])
    .examples(&[Example::new(
        "Back to the default",
        "teapot config unset proxy.port",
    )])
    .workflow(&[
        Example::new("See what is set", "teapot config list"),
        Example::new("Remove one", "teapot config unset proxy.port --json"),
    ]);
}

/// Where `config.toml` is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConfigLocation {
    /// The file.
    pub path: String,
    /// Whether it exists.
    pub exists: bool,
}

/// `teapot config path`.
#[derive(Debug)]
pub struct ConfigPath;

impl Command for ConfigPath {
    type Args = NoArgs;
    type Output = ConfigLocation;
    const SPEC: CommandSpec =
        CommandSpec::new("config.path", "Show where config.toml is", "config")
            .examples(&[Example::new("The file's path", "teapot config path")])
            .workflow(&[Example::new(
                "Find the file to edit by hand",
                "teapot config path --json",
            )]);
}

/// The outcome of a reload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReloadResult {
    /// The file.
    pub path: String,
    /// Whether the file is valid.
    pub valid: bool,
    /// Whether a running engine applied it.
    pub applied: bool,
}

/// `teapot config reload`.
#[derive(Debug)]
pub struct ConfigReload;

impl Command for ConfigReload {
    type Args = NoArgs;
    type Output = ReloadResult;
    const SPEC: CommandSpec =
        CommandSpec::new("config.reload", "Check config.toml after an edit", "reload")
            .about(
                "Use it after editing config.toml by hand: the file is checked and an invalid \
         one is reported. An engine reads config.toml only at start-up and has no \
         live reload yet, so the result says `applied: false` and advises a \
         restart; nothing is pretended. Policy keys are refused while the \
         engine's policy is locked.",
            )
            .mutating()
            .offline()
            .examples(&[Example::new("Apply a hand edit", "teapot config reload")])
            .workflow(&[
                Example::new("Find the file", "teapot config path"),
                Example::new("Apply the edit", "teapot config reload --json"),
            ]);
}
