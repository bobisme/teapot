//! Replace the process with playpen.
//!
//! The command is `playpen run --pass P --host NAME=ADDR --expose DIR --report R -- teapot ...`
//! with one `--host` per pinned name, the socket directory as `DIR` and
//! `.teapot/playpen-report.json` as `R`. The expose directory is created 0700 on
//! the host first.
//!
//! Owner: bn-wzw.
