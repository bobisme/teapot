//! Listener modes.
//!
//! Plan 3.1, 7.1: `Mode { Regular, Reverse { target },
//! Upstream { proxy } }`, parsed and validated once from `--mode` and
//! `proxy.mode` (`reverse:https://host:port`, `upstream:http://host:port`;
//! http or https for reverse, http for upstream, host and port required,
//! no path but `/` for reverse), with errors that name the expected form.
//! Changing the mode needs a restart.
//!
//! Owner: bn-ouw4 (M4, notes/m4-layout.md).
