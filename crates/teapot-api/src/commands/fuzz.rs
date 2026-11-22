//! `fuzz start|status|results|stop`: types.
//!
//! `fuzz start <id|url> --at <spec>... | --raw <file>`, `fuzz status
//! [<job>]`, `fuzz results <job> [--sort <col>] [--matched]`, `fuzz stop
//! [<job>]`: types (plan 9.8). Job kind `fuzz` (`JOB_KIND = "fuzz"`).
//!
//! `start` takes `--payloads <source>` (one per position), `--mode
//! sniper|pitchfork|cluster`, `--match <filter>`, `--extract <rule>`,
//! `--session`, `--preset content` (bn-2b2e), `--macro NAME --step N`
//! (bn-2ouu), `--max-requests`, `--max-time`, `--rate`, `--wait`,
//! `--dry-run`, and `--yes` for a non-GET/HEAD base request.
//!
//! Owner: bn-1hcj, who writes every argument above; bn-2b2e and bn-2ouu
//! change only the handler, in that order. M5, notes/m5-layout.md.
