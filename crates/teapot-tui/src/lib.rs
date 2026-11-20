//! Views, widgets and the engine bridge. This is the only crate that may depend
//! on frankentui. It must not contain proxy, storage or protocol logic; it
//! drives the program through `teapot-api` commands.
