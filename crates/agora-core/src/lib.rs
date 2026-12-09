//! Agora pure logic. Everything here runs on the user's device; nothing in this
//! crate performs I/O, so ranking and trust never leave the device.
//!
//! * governance - threshold-governed charter chain + auditable mod-log evaluation
//! * trust      - trust propagation, account-age gating, coordinated-cluster dampening
//! * rank       - Hot / Best / Top / Rising / New over trust-weighted tallies
//! * rules      - a tiny, total, bounded feed-rule language
//! * plugin     - WebAssembly ranking plugins with zero imports, fuel and memory caps
//! * labels     - subscribable signed label lists, evaluated on the device
//! * search     - BM25 full-text index over the local cache
//! * recommend  - private, explainable community recommendations

pub mod governance;
pub mod labels;
pub mod plugin;
pub mod rank;
pub mod recommend;
pub mod rules;
pub mod search;
pub mod trust;
