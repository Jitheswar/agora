//! Agora wire protocol.
//!
//! Agora speaks plain Nostr (NIP-01) over WebSockets. This crate is the pure,
//! I/O-free core shared by relays, clients and fuzzers:
//!
//! * event   - canonical serialization, ids, BIP-340 signatures, shape limits
//! * keys    - secp256k1 x-only keys (zeroized on drop)
//! * pow     - NIP-13 proof of work (committed target, multi-threaded miner)
//! * filter  - NIP-01 subscription filters and matching
//! * message - client/relay wire messages with hard size limits
//! * kinds   - event kinds used by Agora
//! * model   - typed builders/parsers for communities, posts, votes, moderation
//! * social  - label lists, directories, starter packs, invite links
//!
//! Every parser in this crate is fuzzed (see /fuzz) and must never panic.

pub mod event;
pub mod filter;
pub mod hexbytes;
pub mod keys;
pub mod kinds;
pub mod message;
pub mod model;
pub mod pow;
pub mod social;

pub use event::{Event, EventError, Tag, UnsignedEvent};
pub use filter::Filter;
pub use hexbytes::{EventId, PubKey, Sig};
pub use keys::Keys;
pub use message::{ClientMessage, RelayMessage};

/// Hard limits enforced on every untrusted input.
pub mod limits {
    /// Max serialized size of a single event (JSON bytes).
    pub const MAX_EVENT_BYTES: usize = 128 * 1024;
    /// Max size of one websocket message.
    pub const MAX_MESSAGE_BYTES: usize = 192 * 1024;
    pub const MAX_TAGS: usize = 256;
    pub const MAX_TAG_ITEMS: usize = 16;
    pub const MAX_TAG_ITEM_BYTES: usize = 4096;
    pub const MAX_CONTENT_BYTES: usize = 64 * 1024;
    pub const MAX_FILTERS_PER_REQ: usize = 16;
    pub const MAX_FILTER_VALUES: usize = 512;
    pub const MAX_SUB_ID_BYTES: usize = 64;
    pub const MAX_LIMIT: u32 = 2000;
}
