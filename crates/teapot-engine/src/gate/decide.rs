//! Ask `Pass::permits_named` once per distinct canonical wire name; IPv4-mapped
//! addresses asked as IPv4; every answer must allow.
//!
//! Implements `upstream::gate_hook`.
//!
//! Owner: bn-3e1.
