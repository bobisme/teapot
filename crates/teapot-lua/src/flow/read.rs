//! Read access to flow objects (plan 8.2; bn-1px3).
//!
//! Method, URL parts (scheme, host, port, path, query), status, ordered
//! headers (`get`, `get_all`, `names`, iteration; exact bytes, order,
//! casing and duplicates), body as a raw Lua string (binary safe), `:text()`,
//! `:json()` (nil plus an error string on invalid JSON), `:form()`; flow id,
//! origin, parent, tags, `in_scope`, timing. Decoded body by default,
//! `raw_body` for the wire bytes. A body that is absent says why
//! (`body_state`, from [`crate::handoff::BodyState`]), never an empty string.
//! Each field's reference text goes into [`crate::api::reference::REFERENCE`].
//!
//! Owner: bn-1px3.
