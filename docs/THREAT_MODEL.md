# Threat model

## Assets

1. **User anonymity.** No link from a persona to a real identity, IP address, or device, and no link between two personas of the same user.
2. **Availability.** A community stays readable and writable while at least one of its relays or a reachable mirror survives.
3. **Integrity.** Nobody can forge, alter or silently reorder content, votes, moderation, or the charter.
4. **Ranking quality.** Hot, Best and Top reflect honest members, not bots or brigades.
5. **Device secrets.** Keys and history stay unreadable on a seized, locked device.

## Adversaries

| adversary | capabilities |
|---|---|
| Relay operator (malicious or coerced) | sees every event sent to its relay, connection timing, and Tor circuits (not IPs); can drop, delay, or withhold; can be seized or shut down |
| Network observer (ISP or local) | sees that you use Tor |
| Spammer or botnet | unlimited keys, CPU for PoW, patience (sleepers), coordination |
| Coerced or rogue moderator | holds a moderator key |
| Device seizure | a powered-off or locked device |
| Malicious content | crafted images, video, JSON, WASM plugins, links, themes |
| Global passive adversary | observes both ends of Tor: out of scope, as with Tor itself |

## Defenses by asset

### Anonymity

* **Keys.** Keys come from a random seed stored only in the encrypted store. Personas are derived with HKDF (`info = persona index`), and published data contains nothing that links one persona to another.
* **Network.** Every connection goes through Tor SOCKS5 with ATYP=DOMAIN, so hostnames are never resolved locally. Each persona uses a random SOCKS username, so Tor's IsolateSOCKSAuth gives it separate circuits. Shared fetches use another random token. Isolation tokens are random rather than derived from keys. *Proof:* `agora-e2e/tests/tor.rs` (SOCKS isolation, including repair) and `tests/leak_audit.rs`. The leak audit runs the real CLI under an LD_PRELOAD shim and asserts that every `connect` goes only to the SOCKS port and that no DNS lookup happens.
* **No clearnet.** The only transports are Tor and a loopback-only development transport, which refuses non-loopback addresses. A static check (`tests/no_sockets.rs`) confirms that no crate outside `agora-net` opens outbound sockets, resolves names, or depends on an HTTP client.
* **Timing correlation:**
  * `created_at` is fuzzed backwards by up to 30 s.
  * Publishing waits a random 0-1.5 s.
  * When a *different* persona published recently, the client waits a randomized gap (default 20-40 s), so back-to-back activity on one device doesn't link two personas at a relay.
  * **Delayed sending** (optional; Settings, or `agora settings send-delay <secs>`):
    * Every post, comment, vote, report or mod action waits an independent random delay. The delay is drawn from an exponential distribution (a Poisson process) with the mean you choose, truncated at 270 s to stay inside relays' 5-minute future-skew window.
    * The event is signed with the planned send time as `created_at` and is sent only then. The browser UI sends in the background; the CLI sends on its next `sync` or `outbox flush`.
    * It *does* hide when you actually acted from anyone who sees the event, and it smears session timing across personas, so bursts of activity from one person no longer line up across personas.
    * It does *not* defeat an adversary watching both your network uplink and the relay at the moment of sending. That end-to-end correlation is outside Tor's threat model too, and defeating it would need constant-rate cover traffic, which Agora doesn't do.
    * *Proof:* `agora-e2e/tests/privacy_modes.rs`. Nothing reaches the relay before the scheduled time, `created_at` equals the send time, and delivery still happens.
  * Residual risk: a relay that sees one persona's circuit reconnect at the same moments as another's can still correlate them over long periods; delayed sending makes this much weaker but not impossible. Use separate devices or Tor instances for high-risk personas.
* **Timestamp spoofing:**
  * Relays reject `created_at` more than 5 minutes in the future.
  * Relays reject events older than 48 h before the key was first seen at that relay. This stops fake account age.
  * Clients take account age from the earliest *relay-receipt quorum*, not from self-asserted timestamps.
* **Media:**
  * Images are decoded and re-encoded inside a sandboxed worker, which drops EXIF, XMP, ICC and comments.
  * An optional "unlink" step adds ±1 perturbation to pixels, so identical uploads from two personas have different hashes.
  * **MP4 is scrubbed in place and fails closed**, with sizes and offsets unchanged:
    * **Codec allowlist.** Only H.264/HEVC video and AAC audio (LC or HE-AAC, without a free-text program config) are accepted. AV1, MPEG-4 Part 2, Motion-JPEG, VP9, Opus, encrypted entries, external data references and fragmented files are refused.
    * **Box allowlist.** Every box anywhere in the file that isn't on an explicit list of structural and codec boxes, each kept only under its proper parent, becomes a zeroed `free` box. This covers udta, meta, uuid/XMP, GPS atoms and any unknown or vendor box. ICC colour profiles are dropped.
    * **Blanked fields inside kept boxes:**
      * creation/modification times;
      * `hdlr` names and manufacturer;
      * encoder "compressorname" and vendor fields;
      * any bytes after a box's defined fields.
    * **NAL allowlist in every video sample.** SEI (encoder strings, camera user data), reserved and vendor NAL types, and non-standard filler all become standard filler of the same size.
    * **Non-audio/video tracks** (GoPro `gpmd` GPS telemetry, `camm` camera motion, subtitles, timecode) have their samples and sample entries zeroed.
    * Bytes in `mdat` that no track references are zeroed.
    * The sanitizer re-checks its own output with `check_clean`, which rejects any non-allowlisted box, NAL unit or leftover field.
    * *Proof:* `agora-media/tests/mp4_samples.rs`. It includes real ffmpeg x264 + AAC + subtitle and x265 + AAC QuickTime files, which still decode after scrubbing.
  * **Kept:** numeric playback fields such as brands, timescales, durations, track IDs, matrix, language, profile/level and bitrates.
  * **Residual:**
    * Pixels and audio samples are not re-encoded, so image or video content, sensor noise or a voice can still identify someone.
    * AAC fill and data-stream elements inside audio frames are not parsed. They are audio-bitstream internals, not container metadata.
    * **"Remove sound from videos"** (per post, or as a default) drops every audio track in the sandbox and zeroes its samples. This removes both the voice and that last unparsed audio channel. *Proof:* `privacy_modes.rs` uploads a real H.264 + AAC video; ffprobe finds no audio stream in what the relay serves, and the video still decodes.
    * Never post originals you've shared elsewhere.
* **Links:** No link previews are fetched. Links are shown, never auto-loaded. Tracking parameters (utm_*, fbclid, gclid, …) and fragments are removed, and URLs carrying credentials are rejected. Hosts are shown in their punycode form, which exposes IDN homographs.
* **Plugins and themes:**
  * WASM plugins get no imports at all (no I/O, clock, or network), 200k fuel per call, and 1 MiB of memory. They return only a number.
  * Plugins are installed from a file or through the browser UI. The UI rejects any module that imports anything.
  * Themes are a validated palette. In the browser UI, themes are fixed built-in CSS, and the only user-supplied value is an accent colour restricted to `#rrggbb`. They are served as a same-origin stylesheet, so the CSP still forbids inline styles.
  * Terminal control characters are stripped from all rendered content.

### Local web UI (`agora ui`)

The browser is a large attack surface and isn't Tor-aware, so the UI treats it as untrusted:

* **Loopback only.** The UI listens only on 127.0.0.1. Every request needs this run's session cookie (HttpOnly, SameSite=Strict), which is obtained through a one-time random login link printed in the terminal. Other local users and websites can't use it.
* **DNS rebinding.** The Host header must be `127.0.0.1:<port>` or `localhost:<port>`.
* **CSRF.**
  * Every POST carries a per-run token.
  * A cross-origin `Origin` header is refused.
  * Redirect targets must be same-site paths, so there are no open redirects.
* **The browser never touches the network:**
  * The CSP is `default-src 'none'` and allows only same-origin images, media, styles and forms. There are no scripts at all.
  * Media is fetched by the client over Tor, verified by hash, and served from the UI's origin with a `sandbox` CSP and `nosniff`.
  * External links are rendered as text, never as `href`s.
  * There are no web fonts and no third-party resources. Referrer-Policy is `no-referrer`.
* **Escaping.** All user content is HTML-escaped after control characters are stripped.
* **Proof:**
  * `tests/web_ui.rs` checks authentication, Host/CSRF/Origin rejection, headers, XSS escaping, and that every `src`/`href`/`action` is a same-origin path.
  * `tests/leak_audit.rs` runs a full UI session in Tor mode under the LD_PRELOAD shim and finds only SOCKS-port connections and 0 DNS lookups.
* **Residual risks:**
  * The login link is in the terminal and the browser history for that run. Anyone with your unlocked desktop session can use the UI, just as they could use the CLI.
  * Browser caches may keep viewed media. Media responses are `private`, and pages are `no-store`.
  * Use a private window, or Tor Browser, if that matters to you.

### Availability and censorship resistance

* Every charter lists several relays and media servers run by independent operators.
* Clients publish to all of them, query all of them, fail over automatically, and repair a wiped or replaced relay. *Proof:* `tests/failover.rs` and the real-Tor onion test, which kills a relay mid-session.
* Media is content-addressed and uploaded everywhere. Clients fetch a blob by its hash from *any* of the community's media servers (Blossom `GET /<sha256>`), not only from the URL in the post, so media survives the loss of the server it was first uploaded to.
* Relays can be added through a charter revision.
* The transport trait allows non-Tor transports (e.g. Alternet) without touching higher layers.
* Residual risk: repair only covers events within relay backdating limits. Events older than 48 h relative to a key's first appearance at a *new* relay are refused there, so a brand-new replacement relay holds history only through clients' local caches.

### Integrity

* Everything is signed. Ids are content hashes. Media is hash-verified.
* The charter chain and moderation evaluation are deterministic, so a relay can withhold events but can't change their outcome.
* Withholding is mitigated by querying several relays.

### Moderation that survives moderator loss or coercion

* Moderator teams are m-of-n.
* A coerced moderator's removals are countered one-for-one by honest moderators.
* Removing a moderator through a charter revision voids all of their actions.
* If the whole team is captured, users fork-view locally, or re-found the community. Content is portable because it is just signed events.
* The moderation log is public.
* Appeals are restricted to the affected party and cost PoW.

### Ranking quality (anti-manipulation)

Mechanisms:

* **PoW**, with more for new keys and for reports.
* **Rate limits**, with 20 events per hour for new keys.
* **Duplicate-content throttle.**
* **Trust:**
  * Personalized PageRank from the moderators, the viewer's own personas, and keys the viewer trusts. Damping is 0.7 and scores are normalized by reach.
  * The age ramp starts at 1 day and reaches full weight at 14 days. Downvotes count only from accounts at least 3 days old.
  * An unendorsed account counts at a baseline of 0.2, with log compression after 2 voices.
  * All unendorsed downvotes on an item together are capped at 3 voices.
  * All unendorsed reporters of an item together count as at most 1 voice.
* **Cluster dampening.** Voters with highly similar IDF-weighted vote vectors at similar times are merged into the cluster of a higher-trust leader, and each cluster gives one voice per item. Clustering never absorbs seeds and never absorbs into a lower-trust leader, so bots copying honest users can't frame them.
* **Ranking gates.** Hot and Rising exclude items that have no earned upvotes and an unendorsed author, and show at most 3 items per author.

Red-team results (`cargo run --release -p agora-sim -- 5`, all 5 seeds pass; see SECURITY_AUDIT.md):

| attack | result |
|---|---|
| burst spam (2000 posts) | 0 in the top 25 of Hot, Rising and Top |
| naive coordinated bots (500) | collapse to 1 voice |
| astroturf, camouflaged (300 / 3000 bots) | target never reaches Hot; the top-10 is unchanged |
| sleepers (200 aged accounts) | 0 earned trust; target never reaches Hot |
| bought endorsement (1 honest member endorses a squad of 30) | squad earns < 0.01 trust, 1 voice |
| downvote burying (300 / 3000 bots) | effective weight ≤ 3; victim moves from #1 to #2 |
| framing (bots copy honest voters) | 0 honest users absorbed, 0 trust drop |
| report flood (1000 reporters per target) | flood weight ≤ 1; the genuine report stays first in the queue |

Known residual risks:

* Camouflaged bots that vote diversely are **not** clustered, so each stays an individual voice. They carry no earned trust, though, and the baseline and log compression bound them: 3000 such bots couldn't push a target into Hot. Their remaining effect on Top for new items is the cost of letting unendorsed newcomers be heard at all.
* Honest communities with *no* moderator activity have weak trust seeds. Ranking then degrades toward the age-gated baseline, which is still bounded.

### Device

* **Store.**
  * The store is a single file encrypted with the XChaCha20-Poly1305 STREAM construction in 64 KiB chunks, under a key from Argon2id (19 MiB, 2 iterations; configurable).
  * Truncation, reordering and tampering are detected.
  * Plaintext never touches disk and is never held in memory as a whole.
  * Writes are atomic through a temporary file and rename.
  * A byte budget evicts old cached content: 32 MiB by default, 16 MiB in data-saver mode.
  * Plugins installed from the UI are kept inside the encrypted store.
* **Panic wipe.** Overwrites the store and deletes it. Residual: SSD wear levelling and filesystem journals may keep old blocks, so use full-disk encryption.
* **Shell history.** `--body -` and `comment <id> -` read from stdin, keeping text out of shell history and `ps`.
* The passphrase is read without echo. `AGORA_PASSPHRASE` exists for automation; avoid it on shared machines.

### Server-side screening

* Relays compare uploads against operator-imported hash lists: exact SHA-256 values and 64-bit pHashes within a Hamming radius.
* The comparison runs on the relay, inside the sandboxed worker, and the lists never reach clients.
* A matching upload is refused and its hash blocked.
* Residual: pHash can be evaded by heavy transforms and can produce false positives. Operators should review matches.

### Onboarding and the managed Tor

* **No blank spinner.** `agora ui --managed-tor` and the desktop app can start their own `tor` (`ClientOnly`, loopback SOCKS with `IsolateSOCKSAuth`, tied to the app with `__OwningControllerProcess`). Until it reports "Bootstrapped 100%", the client is *offline*. Users read the encrypted cache (or an invite file's signed snapshot), and posts, comments and votes are signed and queued, never sent around Tor. Once Tor is ready, queued invites are applied, the outbox is flushed and communities sync.
* **First run in the browser.** The UI starts with no store. Creating, unlocking and restoring happen on the token-protected loopback page (same CSRF, Host and Origin checks as every other POST). The suggested passphrase is 100 random bits, generated locally.
* **Residual:** Tor's own state (consensus, guard choice, logs at notice level) is written unencrypted to `<store>.tor/`, mode 0700. It shows that Tor was used on this device; it doesn't show what was read or posted. Use full-disk encryption, or point `--tor` at an existing Tor.

### Discovery, invites and search

* **Directories** are signed lists that anyone can publish. None is authoritative and the client merges those the user follows. A directory can list a malicious community, but joining still needs the user's click, and the community's own charter chain is verified as usual.
* **Invites (starter packs)** are signature-checked when parsed. A pack can add relays, directories and lists, but **trust anchors and hiding lists only take effect if the signer is a current moderator** of the community, according to the charter chain the client verified itself after syncing. A forged or non-moderator pack can't inject trust: its lists arrive only as warnings. Invite files are capped at 16 MiB and 5000 events, every event is verified, and only events of the invited communities are imported.
* **Lurker privacy.** Lists, directories and server searches are fetched on a **fresh Tor circuit per object or query**, never on a persona's circuit and never signed. So no relay sees one connection asking for a user's whole set of subscriptions, and no lookup is tied to an identity. Local search (BM25 over the encrypted cache) never touches the network. Recommendations are computed only from data already on the device, and nothing is sent.
* **Server search is opt-in** (Settings, off by default). The relay sees the search words, but not who searched. *Residual:* rare search words, especially when combined with an unusual join soon after, can still hint at interests. Keep server search off for sensitive topics; local search covers everything already synced.
* **Public Nostr feeds** are read-only, use a dedicated isolation token, and render notes as plain text (no images, no link previews). Agora never publishes to them.
* *Proof:* `tests/journey.rs` (invite verification, directory, local and server search, joining from search results) and `tests/leak_audit.rs` (`discovery_and_onboarding_only_talk_to_socks`: browser onboarding, invite, directory and list lookups, server search, Nostr feed, recovery kit and invite QR; SOCKS only, no DNS, at least 6 distinct isolation tokens). Parsers are fuzzed (`social` target).

### Composable moderation (label lists)

* Lists are signed, replaceable and capped at 240 entries, and they're applied on the device. Users choose per list whether matches are *hidden* or only *flagged*. A community's charter can adopt lists (hide by default), and each member can opt out of those per community.
* Following a list is never announced, and mutes are local only.
* **Abuse resistance.** A list can only change what *its subscribers* see. It never touches relays or other users. A user's own content and votes are never hidden from them, so a hostile list can't make someone believe their post was removed. Votes from hidden or muted keys don't count in that viewer's ranking. *Residual:* a widely followed but malicious list can suppress honest users for its followers. Mitigations: lists are attributable (signed), the UI shows which list flagged an item and why, and switching a list to "warn" or unfollowing it is one click.

### Identity recovery

* **Recovery kit + code.** The kit is AEAD ciphertext under Argon2id of a random 128-bit code (not a user-chosen passphrase), so a stolen kit can't be brute-forced. The code has a checksum (typos are detected before decryption) and is shown only on explicit request, on a no-store page.
* **Shamir pieces (k-of-n)** over GF(2^8). Fewer than k pieces reveal nothing. An integrity tag rejects mixed or damaged pieces. Pieces restore every seed-derived persona; communities are rejoined through invites.
* **Burner personas** use independent random keys and are excluded from kits and pieces by design, so a compromised backup can never reveal or link them.
* Restored personas get a fresh "first seen" time, so relays apply new-key PoW and rate limits as usual.
* *Residual:* anyone holding the kit and the code, or k pieces, *is* the user. Keep the code apart from the kit, and give pieces to people who don't know each other. Kits and pieces don't expire; making a new identity is the only revocation.
* *Proof:* `agora-client` recovery tests (every k-subset restores, k−1 pieces are consistent with any secret, typo and wrong-code handling), `tests/journey.rs` (lose the device, restore in the browser, same key and communities), `tests/app_api.rs`. Parsers are fuzzed (`recovery` target).

### Native apps (desktop, C ABI)

* The **GPUI desktop app** and the **C ABI** (`agora-ffi`) are thin layers over `agora_client::api::Session`, so all network I/O still goes through the client core and its transports.
* GPUI's HTTP client is replaced with `BlockedHttpClient`. The app never loads URIs, never opens URLs, and paints QR codes itself. A static test forbids those APIs. Launched under the leak shim, the app makes only local Unix-socket connections (display server, D-Bus).
* The C ABI catches panics, checks UTF-8, and returns owned strings. *Proof:* a C program linked against `libagora_ffi` runs an invite join and sync in Tor mode under the leak shim: SOCKS only, no DNS (`tests/app_api.rs`).
* *Residual:* the desktop app pulls in GPUI's large dependency tree (14 "unmaintained" advisories, no vulnerabilities; see SECURITY_AUDIT.md). It runs only on the user's own data, and none of that code is in the network path.

### Community nodes

* `agora-relay node up` binds the relay to 127.0.0.1 and publishes it only as an onion service with Tor's PoW defences, intro rate limits, stream caps and an optional bandwidth cap.
* Storage caps keep a full disk from taking a node down silently. When the database is full, only governance events (charters, moderation, appeals, deletions) are still accepted, so a community can always migrate away.
* `/health` shows public numbers only.
* Hash lists dropped into `hashlists/` and the optional screening command run on the server only. The screening command runs with a cleared environment and fails closed by default. The uploader only learns that the upload was rejected, never why or against which list.
* Search uses quoted FTS5 terms, so queries can't inject FTS syntax (fuzzed: `social` target).

## Out of scope

* A global passive adversary correlating Tor traffic end to end.
* A compromised device OS while it is unlocked.
* Content-based stylometry linking personas. Users should vary their writing.
