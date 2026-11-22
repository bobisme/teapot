//! `scan start [<filter>|<id>]`, `scan status [<job>]`, `scan stop [<job>]`:
//! types (plan 7.1, 7.2, 9.2). Job kind `scan` (`JOB_KIND = "scan"`).
//!
//! `start` takes `--profile quick|standard|thorough`, `--checks <ids>`,
//! `--points <classes>` (`query,body,path,cookie,header,ambient`),
//! `--methods all` (with `--yes`; GET and HEAD otherwise), `--session`,
//! `--sessions a,b` (for `authz.idor`), `--passive` (replay history through
//! the passive checks, bn-hga0), `--macro NAME --step N` (bn-2ouu fills
//! them), `--max-requests`, `--max-time`, `--rate`, `--wait`, `--fail-on
//! <severity>` (exit 3), `--dry-run` (the estimate; sends nothing). The
//! result and status always carry the points skipped for their method and
//! the exact command that includes them (lead decision).
//!
//! Owner: bn-8gw9, who writes every argument above and wires `--passive`
//! to bn-hga0's replay function (bn-hga0 lands first). bn-2ouu (`--macro`)
//! changes only the handler (`teapot-engine::commands::scan`). M5,
//! notes/m5-layout.md.
