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

## Discovery and composable safety (v2 additions)

Three signed, **replaceable** kinds. For each `(author, kind, d)` only the newest `created_at`
counts (ties: lowest id). Relays hide superseded versions; clients apply the same rule
themselves and never trust a relay's choice.

| kind | name | tags | content |
|---|---|---|---|
| 4565 | label list | `["d", name]`, `["title", t]`, then per entry `["p", pubkey, label, reason]`, `["e", event_id, label, reason]` or `["x", sha256, label, reason]` (≤ 240 entries) | about |
| 4566 | directory | `["d", name]`, `["title", t]`, then per community `["c", community_id, name, about, relay...]` (≤ 240, ≤ 8 ws/wss relays each) | about |
| 4567 | starter pack | `["d", name]`, `["title", t]`, `["c", ...]` communities, `["p", pubkey, "anchor"]` trust anchors, `["list", author, d]`, `["dir", author, d]`, `["relay", url]`, `["media", url]` (≤ 32 of each) | about |

Labels: `spam`, `nsfw`, `illegal`, `harassment`, `impersonation`, `scam`; anything else reads as `other`.
Text fields are clipped (300 chars; about 2000) and control characters are dropped.

**Charters** may adopt label lists with `["list", author, d]` tags (≤ 16). Members apply those
lists in the community with action *hide*, unless they opt out on their device.

**Applying lists (client).** A subscription is `(list, action = warn | hide, labels?, scope = community?)`.
Matches are on the author key, the event id or a media hash. *Hide* wins over *warn*. A user's own
content and votes are never hidden from them. Votes from muted or list-hidden keys don't count in the
viewer's ranking. Mutes are local and never published.

**Starter-pack trust.** Anchors and *hide*-scoped lists from a pack take effect only if the pack's
signer is a **current moderator** in the charter chain the client verified itself after syncing. A
pack from anyone else can add the community, directories and relays, and its lists only as *warn*.

### Web permalinks (read-only viewer)

A relay with the viewer on (or a standalone `agora-relay viewer`) serves stable, unauthenticated HTML
URLs. They're derived only from event ids, so any viewer reading the same relays resolves the same link:
`/v/c/<community>`, `/v/c/<community>/modlog`, `/v/p/<post>[?focus=<comment>]`, `/v/r/<comment>`
(the reply, its ancestors via `e` tags up to the root `E`, and its direct children), and `/v/e/<id>`
(redirects any id). Each page offers `agora://c/<community>?r=<relay>…` from the verified charter as
the hand-off to the app. The viewer is a client: it applies the same verification and moderation rules
as section "Governance" and never writes events.

### Links and invites

* `agora://c/<community-id>?r=<pct-encoded relay>&r=...`: a plain community link (≤ 8 relays).
* `agora://invite/<base64url(starter-pack event JSON)>`: a self-contained invite (≤ 8 KiB),
  signature-verified on parse. Shareable as text or QR code.
* Invite file: `{"agora_invite":1,"pack":<event>,"events":[<event>...]}`. A snapshot of the community
  (≤ 5000 signed events) so a recipient can read it at once, before Tor is up. Each event is
  verified and must belong to a community in the pack.

### Search (NIP-50)

Filters may carry `"search": "<words>"` (≤ 256 bytes, ≤ 8 terms). Relays index posts, community
genesis, directories and starter packs (SQLite FTS5, `unicode61`, diacritics removed). Each term
becomes a quoted FTS string and terms are OR-ed, so query syntax can't be injected. Clients verify
every result and re-check `filter.matches` locally. Clients send searches only when the user has
enabled server search, over a fresh Tor circuit, signed by no persona.

### Public Nostr feeds (read-only)

Clients may follow hashtags (`#t`) of kind-1 notes on public Nostr relays, over Tor with a dedicated
isolation token. Notes are verified, rendered as plain text, and never replied to or re-published.

### Recovery formats (client-local, documented for interoperability)

* **Kit:** `AGORA-KIT1.<b64url(salt16 ‖ nonce24 ‖ ciphertext)>`. Key = Argon2id (m = 19 MiB, t = 2, p = 1)
  over a random 128-bit recovery code. The code is shown as Crockford base32 groups with a checksum,
  so typos are caught before decryption. Cipher: XChaCha20-Poly1305, AAD `AGORA-KIT1.`. The plaintext
  is a JSON payload: seed, non-burner persona indices and labels, communities with relays, list and
  directory subscriptions, discovery relays.
* **Shard:** `AGORA-SHARD1.<k>.<x>.<set id hex8>.<b64url y>.<check 4hex>`. Shamir over GF(2^8)
  (AES polynomial, constant-time arithmetic). The secret is `seed32 ‖ max_persona_index u32be ‖ tag4`,
  and the tag rejects mixed or damaged shards.
* **Burner personas** use independent random keys and are never part of a kit or a shard.
