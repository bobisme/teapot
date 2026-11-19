//! User directories.
//!
//! Pure functions over environment values passed in; no environment or file
//! access here. Directories: data (`~/.local/share/teapot`, the CA and
//! the default project), state (logs, approvals), runtime (`$XDG_RUNTIME_DIR/teapot`,
//! control sockets) and cache (browser profiles).
//!
//! Owner: bn-2my (default project location). One function per directory: a bone
//! that needs a directory before bn-2my lands adds its own function here
//! (bn-2t4 data, bn-1du state, bn-2rt runtime, bn-1a5 cache).
