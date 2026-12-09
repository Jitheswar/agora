//! Agora pure logic. Everything here runs on the user's device; nothing in this
//! crate performs I/O, so ranking and trust never leave the device.
//!
//! * governance - threshold-governed charter chain + auditable mod-log evaluation
//! * trust      - trust propagation, account-age gating, coordinated-cluster dampening
//! * rank       - Hot / Best / Top / Rising / New over trust-weighted tallies
//! * rules      - a tiny, total, bounded feed-rule language
//! * plugin     - WebAssembly ranking plugins with zero imports, fuel and memory caps

pub mod governance;
pub mod plugin;
pub mod rank;
pub mod rules;
pub mod trust;
