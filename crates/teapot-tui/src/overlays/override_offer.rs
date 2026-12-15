//! The runtime override offer (bn-2zg9).
//!
//! With `challenge.auto-impersonate` on, a challenge can switch a host to the
//! impersonate backend for the rest of the engine's life. That backend sends
//! GET and HEAD only, so the engine refuses a later send with a body to the
//! host before anything is sent (`backend-refused`, or `native-required` for
//! a raw send or a race). Its fix is `teapot upstream override clear HOST`.
//!
//! When a send is refused that way, the TUI asks "Clear the override?". Yes
//! runs `upstream.override.clear` through the command client, the command
//! the CLI shows and nothing else, so the engine applies the same refusals
//! (a host config.toml sets, a host with no override) and audits the clear.
//! The refused send is not sent again: the person sends it again after,
//! through scope, the pass and the allocator as always. No refusal is
//! ever turned into a native send on its own.
//!
//! Owner: bn-2zg9.

use serde_json::json;
use teapot_api::registry::CommandError;

use crate::app::App;
use crate::app::actions::{ActionId, run_call};
use crate::app::client::Call;

/// The action a clear the person confirmed runs as.
pub const CLEAR: ActionId = "upstream.override-clear";

/// The command the yes runs.
pub const COMMAND: &str = "upstream.override.clear";

/// The fix of a refusal this offer answers.
const FIX_PREFIX: &str = "teapot upstream override clear ";

/// The host of a refusal whose fix is `teapot upstream override clear
/// <host>` and nothing more; `None` for any other refusal.
#[must_use]
pub fn clear_host(error: &CommandError) -> Option<String> {
    if !matches!(error.reason(), "backend-refused" | "native-required") {
        return None;
    }
    let host = error.fix()?.strip_prefix(FIX_PREFIX)?;
    let plain = !host.is_empty()
        && !host.starts_with('-')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'));
    plain.then(|| host.to_owned())
}

/// Asks "Clear the override?" for the host of `error`. Returns false, and
/// opens nothing, for any other refusal.
pub fn offer(app: &mut App, error: &CommandError) -> bool {
    let Some(host) = clear_host(error) else {
        return false;
    };
    offer_host(app, host);
    true
}

/// Asks "Clear the override?" for `host`.
pub fn offer_host(app: &mut App, host: String) {
    let question = format!(
        "A challenge switched {host} to the impersonate backend, which sends GET and HEAD only, \
         so this request was not sent. Clear the override? {host} then uses native on every \
         port, and automatic switching stays off for it until the engine stops. The request is \
         not sent again: send it again after."
    );
    app.confirm_then(
        "Runtime backend override",
        question,
        ("Clear", "Keep"),
        move |app| run_call(app, CLEAR, Call::new(COMMAND, json!({ "host": host }))),
    );
}
