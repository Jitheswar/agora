# Agora protocol (v1)

Agora is a set of conventions on top of [Nostr NIP-01](https://github.com/nostr-protocol/nips/blob/master/01.md) events, [NIP-13](https://github.com/nostr-protocol/nips/blob/master/13.md) proof-of-work, [NIP-92](https://github.com/nostr-protocol/nips/blob/master/92.md) media tags, and [Blossom](https://github.com/hzrd149/blossom) (BUD-01/02) blob storage. Any Nostr relay can store Agora events. Agora relays add policy (see OPERATING.md).

## Events

Standard NIP-01: `id = sha256(canonical [0,pubkey,created_at,kind,tags,content])`, with a BIP-340 Schnorr signature over `id`. Parsers are strict:

* unknown JSON fields are rejected;
* hex must be lowercase and of exact length;
* size limits apply to the total event (`MAX_EVENT_BYTES`), content, tag count, and tag item length.

Every Agora event carries a NIP-13 nonce tag `["nonce", n, target]`. The committed target must be at least the relay's requirement, so a lucky hash can't stand in for committed work.

| kind | name | tags | content |
|---|---|---|---|
| 4560 | community genesis | `name`, `mod` × n (pubkeys), `threshold` m, `relay` × k, `media` × j | about + rules (JSON) |
| 4561 | charter revision | `h` community, `seq`, `prev` (previous charter event id) + charter fields | as genesis |
| 4562 | charter endorsement | `h`, `e` revision | – |
| 11 | post | `h`, `title`, optional `r` link, `imeta` × n | body (markdown, rendered as text) |
| 1111 | comment | `h`, `E` root post, `e` parent | text |
| 7 | vote | `h`, `e` target, `p` target author | `+` or `-` (a later vote by the same key replaces an earlier one; `""` clears) |
| 16 | repost / crosspost | `h` destination community, `e` original, `p` original author | original event JSON |
| 1984 | report | `h`, `e` target, `p` target author, `reason` (spam, illegal, harassment, offtopic, other) | free text |
| 4563 | mod action | `h`, `action` (remove, reinstate, ban, unban), `e` (events) or `p` (keys), optional `appeal` | reason |
| 4564 | appeal | `h`, `e` the mod action being appealed | text |
| 5 | deletion (NIP-09) | `e` × n (own events only) | – |
| 24242 | Blossom auth | `t` verb, `x` sha256, `expiration` | – |

The **community id** is the genesis event id. It is self-certifying: whoever knows the id can verify the genesis and the whole charter chain from any relay.

### Media (`imeta`)

`["imeta", "url <blossom-url>", "x <sha256>", "m <mime>", "size <n>", "dim <w>x<h>"]`. Clients upload the same sanitized blob to every media server in the charter. On download a client accepts bytes only when their SHA-256 matches `x`, so a server can refuse to serve a blob but can't alter it. Uploads require a kind-24242 auth event bound to the verb, the hash and a short expiry.

## Governance

* **Charter chain.** A revision `seq = s+1` that names the current charter as `prev` takes effect once it has m distinct endorsements from the current moderator set. The proposer's own signature counts as one. Among competing valid revisions, the one with the most endorsements wins; a tie goes to the lowest id. Everything here is deterministic, so every client resolves the same charter.
* **Moderation** is evaluated against the moderator set **at evaluation time**:
  * Actions by a removed moderator lose their effect. Their status shows as `FormerModerator`, but they stay in the log.
  * Per target, restrictive actions (+1) and inverse actions (−1) from distinct current moderators are summed. Hidden ⇔ net > 0, so one honest moderator can counter one coerced moderator.
* **Appeals** count only when signed by the author of the moderated content or by the banned key, and they require PoW. A moderator resolves an appeal with a reinstate or unban that references it.
* **Fork view.** A client may locally override the moderator set (`agora community fork-view`). This is the escape hatch when a whole moderator team is captured. It touches no shared state.

## Sync and failover

* Clients send identical events to every relay in the charter. An event counts as published once any relay acknowledges it; the rest wait in the outbox until a retry succeeds.
* Queries go to all healthy relays; results are merged and de-duplicated by id, with signatures checked. Failing relays get exponential backoff, and a relay that returns invalid events is marked as misbehaving.
* **Repair.** After a sync, each event that some relay returned in the current window but another relay did not is re-sent to the relay that lacks it. The genesis and charter chain are always included. A client re-sends its own events on the owning persona's circuit; other people's events go over a separate, unlinked circuit.

## Relay info (NIP-11)

`GET /` with `Accept: application/nostr+json` returns `limitation.min_pow_difficulty` plus an `agora_pow` object (`base`, `new_key`, `report`, `appeal`, `genesis`). Clients use it to mine the right amount of work, capped at 24 bits, so a hostile relay can't burn device CPU.

## Client-side ranking

Each client ranks locally from votes it has fetched (see THREAT_MODEL.md, "Anti-manipulation"). The algorithm is part of the client, not the protocol: different clients may rank differently, and no server can influence ranking beyond withholding events.
