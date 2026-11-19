//! Sans-io core: flow model, HTTP/1 codec, body decoding, filter language, scope,
//! insertion points, diffing and inference heuristics. Everything that parses
//! hostile input lives here so it can be fuzzed and property-tested directly.
//! It must stay free of async code, sockets and files, and must not depend on
//! asupersync, frankentui or rusqlite.
