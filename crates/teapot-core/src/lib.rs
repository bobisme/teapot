//! Sans-io core: flow model, HTTP/1 codec, body decoding, filter language, scope,
//! insertion points, diffing and inference heuristics. Everything that parses
//! hostile input lives here so it can be fuzzed and property-tested directly.
//! It must stay free of async code, sockets and files, and must not depend on
//! asupersync, frankentui or rusqlite.
//!
//! Module owners for M1 are listed in `notes/m1-layout.md`. Add code inside the
//! module your bone owns; do not add modules here unless your bone's row says so.

// M4 (notes/m4-layout.md, bn-1d7b): authz, challenge, cookie, correlate,
// crawl, discover, html, macros, mode, session, shape; owners in each file.
// M5 (notes/m5-layout.md, bn-2qw2): baseline, findings, fuzz, leads,
// minimise, points, scan; owners in each file.
// bn-3hnr (M6.5, notes/m6-5-layout.md): supplied API descriptions.
pub mod api_doc;
// bn-2u1k (M6.5, notes/m6-5-layout.md): API descriptions inferred from flows.
pub mod api_infer;
pub mod authz;
pub mod baseline;
// bn-1ikr: the one capped line reader (`token crack`, `fuzz --payloads`).
pub mod capped_lines;
pub mod challenge;
pub mod child;
pub mod codec;
pub mod codec_text;
pub mod cookie;
pub mod correlate;
#[cfg(test)]
mod cpu_work;
pub mod crawl;
pub mod decode;
pub mod diff;
pub mod dirs;
pub mod discover;
pub mod edit;
pub mod filter;
pub mod findings;
pub mod flow;
pub mod fuzz;
pub mod html;
pub mod leads;
// bn-gwy8: the one listen-address classifier (setup listener, oob server).
pub mod listen_addr;
pub mod macros;
pub mod minimise;
pub mod mode;
// bn-26rd: the one strict multipart reader (framing, part headers, boundary).
pub mod multipart;
pub mod names;
// bn-272e (M3, notes/m3-layout.md): noise classification.
pub mod noise;
pub mod nuclei;
pub mod points;
// bn-37b2: one list of sensitive names for the exports (teapot-store) and the
// audit log (teapot-api).
pub mod redact;
// bn-i3c1 (M6.5, notes/m6-5-layout.md): CI run baselines and their file.
pub mod run_baseline;
pub mod scan;
pub mod scope;
pub mod session;
pub mod shape;
// bn-12nr: the one shell quoting rule for every printed command.
pub mod shell;
pub mod sniff;

// M6 (notes/m6-layout.md): ownership in each module.
pub mod http2_translate;
pub mod socks5;

// M6.5 (notes/m6-5-layout.md): ownership in each module.
// bn-39uj: hidden-parameter candidates and the bundled word list.
pub mod param_candidates;
// bn-1645: the token workbench (later token bones add submodules).
pub mod token;
// bn-14k3: the one segment rule for URL user information (log, mode errors, recorder).
pub mod userinfo;
// bn-2i78q: the user information a URL parser reads, for refusals only.
pub mod url_credential;
