//! Event kinds. Standard NIPs are reused wherever their semantics fit;
//! Agora-specific governance kinds live in the 456x block (regular events).
//! See docs/PROTOCOL.md.

/// NIP-09 deletion request (author deletes own events).
pub const DELETION: u32 = 5;
/// NIP-18 generic repost; Agora uses it for reposts AND crossposts (h tag = destination).
pub const REPOST: u32 = 16;
/// NIP-25 reaction; Agora votes: content "+", "-" or "" (retract).
pub const VOTE: u32 = 7;
/// NIP-7D thread root: a community post.
pub const POST: u32 = 11;
/// NIP-22 comment: threaded reply under a post.
pub const COMMENT: u32 = 1111;
/// NIP-56 report.
pub const REPORT: u32 = 1984;
/// Community genesis: immutable founding charter. Community id = this event's id.
pub const COMMUNITY_GENESIS: u32 = 4560;
/// Charter revision (mods/threshold/relays/rules), valid only with a threshold of endorsements.
pub const CHARTER_REVISION: u32 = 4561;
/// Endorsement of a charter revision by a moderator.
pub const CHARTER_ENDORSE: u32 = 4562;
/// Moderator action: remove/reinstate content, ban/unban a key. Public mod log.
pub const MOD_ACTION: u32 = 4563;
/// Appeal against a moderator action, by the affected author.
pub const APPEAL: u32 = 4564;
/// Signed, subscribable label list (mute/labeler list). Replaceable per (author, d).
pub const LABEL_LIST: u32 = 4565;
/// Signed community directory. Replaceable per (author, d).
pub const DIRECTORY: u32 = 4566;
/// Signed starter pack / invite bundle. Replaceable per (author, d).
pub const STARTER_PACK: u32 = 4567;
/// NIP-01 short text note: read-only compatibility with public Nostr feeds (never published by Agora).
pub const NOTE: u32 = 1;
/// Blossom (BUD-01/02) HTTP authorization event. Never published to relays.
pub const BLOSSOM_AUTH: u32 = 24242;

/// Kinds an Agora relay stores by default.
pub const STORED: &[u32] = &[
    DELETION, VOTE, POST, REPOST, COMMENT, REPORT, COMMUNITY_GENESIS, CHARTER_REVISION, CHARTER_ENDORSE, MOD_ACTION, APPEAL,
    LABEL_LIST, DIRECTORY, STARTER_PACK,
];

/// Replaceable kinds: only the latest event per (author, kind, d tag) counts.
pub const REPLACEABLE: &[u32] = &[LABEL_LIST, DIRECTORY, STARTER_PACK];
