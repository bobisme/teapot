//! Lab-runtime test harness for the engine and the testbed (plan 14): driver,
//! scripted resolver, clock, virtual network with byte-counting peers, fault
//! wrapper and an Ed25519 test PKI. Test support only: other crates use it as a
//! dev-dependency, never as a normal one.
//!
//! It implements the engine's `Clock`, `Resolve` and `Dial` traits, which live in
//! teapot-engine so production code never depends on this crate.

pub mod clock;
pub mod counting;
pub mod driver;
pub mod early_hello;
pub mod fault;
pub mod ledger;
pub mod peer;
pub mod pki;
pub mod resolver;
pub mod seed_loop;
pub mod split;
pub mod vnet;
