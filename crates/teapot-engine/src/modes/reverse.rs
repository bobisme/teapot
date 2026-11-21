//! Reverse mode.
//!
//! Plan 3.1, 6.2, 6.3, 9.5: every request on the main
//! listener goes to the mode's target (origin-form kept; scheme, port, Host
//! and server name the target's; `--keep-host` keeps the client's Host,
//! still checked against pass names), through the normal pipeline and gate,
//! provenance relayed. The listener peeks: TLS is intercepted with a leaf
//! for the target name, plain HTTP is served plain. Absolute-form requests
//! and CONNECT get 400. `Location` is not rewritten. The setup page is off
//! (`setup_page::served_here`).
//!
//! Owner: bn-arg6 (M4, notes/m4-layout.md).
