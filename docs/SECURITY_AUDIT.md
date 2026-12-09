# Security audit

Results as of 2026-12-09. Reproduce each section with the commands shown.

## Tests: `cargo test --workspace`

152 passed, 0 failed (re-run 2026-12-10 after the viewer, built-in Tor and seed-node work), including the real-Tor onion-service failover test and the built-in Tor tests. That test runs by default when `tor` is installed; set AGORA_SKIP_TOR=1 to skip it offline. 3 tests are ignored: they are corpus and seed generators.

| suite | proves |
|---|---|
| `agora-e2e/tests/failover.rs` | Relays are killed, wiped and restarted mid-session. Publishing and reading keep working, and the wiped relay is repaired, including the charter. |
| `agora-e2e/tests/tor.rs` | Two real Tor onion-service relays. One is killed, and the client fails over over Tor. Runs in the default suite whenever `tor` is installed, and passed in the final run. |
| `agora-e2e/tests/tor.rs` | The SOCKS layer always sends hostnames (ATYP=DOMAIN). Each persona and the shared fetches use distinct random isolation tokens. When a seized relay is replaced, each persona's events are re-sent only on that persona's own circuit. |
| `agora-e2e/tests/leak_audit.rs` | The real `agora` binary runs a full session under an LD_PRELOAD shim (`tools/leakcheck`): init, create, post with an image, sync, feed, persona switch, comment, vote, media download. Result: **11 connections, all to the SOCKS port; 0 DNS lookups.** |
| `agora-e2e/tests/web_ui.rs` | The browser UI end to end: login token, session cookie, Host/CSRF/Origin rejection, CSP and other headers, posting with an image over multipart, serving the sanitized image, comments, votes, saving, moderation, data saver, XSS escaping, no external references. Also checks that media loads by hash from community servers when the post's URL is dead. |
| `agora-e2e/tests/leak_audit.rs` (UI) | A full `agora ui` session in Tor mode under the LD_PRELOAD shim. Result: **every outbound connection goes to the SOCKS port; 0 DNS lookups.** |
| `agora-e2e/tests/privacy_modes.rs` | Delayed sending: nothing reaches the relay before the scheduled time, `created_at` equals the send time, delivery still happens, and delays are exponential and bounded. Audio removal: a real H.264 + AAC upload comes back from the relay with no audio stream and still decodes. |
| `agora-e2e/tests/no_sockets.rs` | Static check: no crate outside `agora-net` opens outbound sockets, resolves names, or depends on an HTTP client. The one allowlisted line is the media sandbox's escape probe, which must be denied. |
| `agora-e2e/tests/journey.rs` | **The cold-start product journey with the real binaries:** a fresh install sets up in the browser (no CLI) and opens a moderator-signed invite (verified against the charter). Then: follow a directory, local search, server search, join from search results; a shared filter list hides a spammer; post, comment, vote; a moderator removes spam and the public log shows it; make a recovery kit, **lose the device**, restore in the browser (same key, same communities, same subscriptions); **deploy a self-hosted node** with `agora-relay node init/up` (health, storage caps, hash-list drop-in imported); the moderator adds it to the charter and one sync copies the history; the original relay is killed and posting and reading **fail over** to the new node. |
| `agora-e2e/tests/leak_audit.rs` (discovery) | Browser onboarding with no store, invite, directory and list lookups, server search, Nostr feed, recovery kit and invite QR, all under the LD_PRELOAD shim in Tor mode. Result: **SOCKS only, 0 DNS lookups, at least 6 distinct isolation tokens.** |
| `agora-e2e/tests/app_api.rs` | The embedding API (`api::Session`, used by the desktop app) against a real relay: onboarding, invite, feed, post, vote, comment, search, recovery kit, restore on a new device. Also a **C program linked against `libagora_ffi`**, run under the leak shim: invite join and sync over SOCKS only, 0 DNS lookups. |
| `agora-e2e/tests/viewer.rs` | **Web viewer, fresh session:** a 62-comment thread with a 10-level chain is published to two relays. Relay A alters the target reply in its database and relay B alters one of its ancestors. A new viewer opens the permalink of the reply 8 levels deep: the highlighted reply, all 8 ancestors in order and only its direct replies are shown, the altered texts never appear, and "View full thread" shows all 62 comments with the reply highlighted. A viewer that can reach only the relay with the altered reply returns 404. When a relay is killed, the viewer keeps serving. XSS and a BiDi override are inert, and pages have no script, no embedded resource, no cookie, and only same-origin or `agora://` links. Also: the text-only seed node (403 on an authorized upload, 404 on blob reads, relay and viewer working) and `agora-relay demo` (the app joins from the printed invite, then fails over). |
| `agora-e2e/tests/embedded_tor.rs` | **Built-in Tor (Arti) with no tor daemon and no SOCKS port on the client side:** create, post with media, join, vote and fail over across two real onion relays. The real `agora` binary runs under the LD_PRELOAD shim with `tor` removed from PATH and no `AGORA_TOR`. Result: **21 connections, all to Tor relays listed in the consensus Arti downloaded or its fallback directories; 0 DNS lookups; 0 loopback connections.** |
| `agora-e2e/tests/no_sockets.rs` (desktop) | The GPUI app installs `BlockedHttpClient` and uses no URL-opening or remote-image API. |
| `agora-relay/tests/discovery.rs` | Replaceable lists and directories (latest wins, even when an older version arrives later), FTS5 search including injection attempts, and the storage cap still admitting moderation when full. |
| `agora-relay/tests/redteam_relay.rs` | Relay-side PoW, anti-backdating, rate limits, the duplicate throttle, and the query deadline. |
| `agora-media` | Metadata removal (EXIF/GPS/XMP/ICC; MP4 boxes, timestamps, SEI, GPS/telemetry tracks, unreferenced mdat bytes; a real ffmpeg/x264 file still decodes after scrubbing), sandbox escape attempts killed by seccomp, Landlock enforcement, and hash-list matching. |

## Red team: `cargo run --release -p agora-sim -- 5`

All scenarios pass on all 5 seeds (re-run after the product work: 0 failures). Summary in THREAT_MODEL.md. Baseline without an attack: Kendall τ ≈ 0.83 between Top ranking and true quality, 0 honest users wrongly clustered, ranking 10k votes in ≈ 80 ms.

## Fuzzing: `cargo +nightly fuzz`, libFuzzer + ASan

* `viewer_escape` (new): the web viewer's escaping on arbitrary text and on the fields of arbitrary events. It asserts that no `<`, `>`, quote, control or BiDi character survives. 3.7 million runs in 180 s: 0 crashes.

| target | input | executions (total) |
|---|---|---|
| event_json | event parse → verify → parse_item → roundtrip | 10.9M |
| client_msg | client wire messages + roundtrip | 11.4M |
| relay_msg | relay wire messages | 10.6M |
| filter | REQ filters + roundtrip + matching | 7.2M |
| rules | feed-rule DSL | 9.0M |
| plugin | arbitrary WASM modules (fuel and memory caps) | 3.1M |
| links_theme | link sanitizer, theme parser, control stripping, endpoint parser | 2.3M |
| trust | structure-aware vote graphs → trust and ranking (finite, bounded) | 0.26M |
| blossom_auth | Authorization header parsing | 16.7M |
| social | invite and community links (roundtrip), starter packs, label lists, directories, client search terms, the relay's FTS5 query builder (asserts every term stays a quoted string) | 1.29M (recorded 3-min run), after a clean 5-min run |
| recovery | recovery codes, kits (KDF only when the code parses), Shamir shards and sets, list-entry text, the local BM25 index and query, interest profiles | 0.39M (recorded 3-min run), after a clean 5-min run |
| media (4 targets, `crates/agora-media/fuzz`) | image sanitize, MP4 rewrite (codec, box and NAL allowlists, sample-table scrubber), check_clean, pHash | 13.8M |

**0 crashes and 0 panics in product code.** One finding came from the harness itself. A too-naive assertion (`!url.contains("utm_")`) fired on a hostname that happened to contain "utm_". The harness now parses query keys; there was no product bug.

Seed corpora: `cargo test -p agora-e2e --test fuzz_seeds -- --ignored`.

## Low-end devices

See PERFORMANCE.md. The real client and UI ran under a 1-CPU, 25 %-quota, 256 MiB cgroup: feeds take 0.1 s warm, and peak memory is 191 MiB for a 75k-event stress cache. The benchmark found an out-of-memory kill on save, which was fixed by moving to the streaming store format.

## Dependencies: `cargo audit`

The first audit flagged three advisories:

* RUSTSEC-2026-0387 (crypto-bigint timing, via k256 0.13);
* RUSTSEC-2026-0620 (curve25519-dalek AVX-512, via ed25519-dalek 2);
* RUSTSEC-2026-0459 (bundled SQLite CVE, via rusqlite 0.32).

All three were fixed by upgrading to k256 0.14, ed25519-dalek 3 and rusqlite 0.43. Re-audit: **0 vulnerabilities**. Re-run after the product work (new crates `agora-ffi`, the `qrcode` dependency): **0 vulnerabilities** (333 crates).

**Open: built-in Tor (Arti 0.49).** It brings the dependency count to 632 crates, and `cargo audit` now reports **2 vulnerabilities**, both only inside Arti's tree, with no fixed upgrade there (arti-client 0.49 is the latest and pins rsa 0.9):

* RUSTSEC-2023-0071 (rsa 0.9 "Marvin", a timing attack on RSA private-key operations), via tor-llcrypto and ssh-key-fork-arti. As an Agora client, Arti uses RSA only to *verify* public signatures (directory authorities, relay certificates) and holds no RSA private key. Our assessment is that it can't be exploited here.
* RUSTSEC-2026-0387 (crypto-bigint 0.5 timing), only through that rsa 0.9, on public values. Our own k256 uses the patched crypto-bigint.

They are **not** suppressed. Accepting them (an `ignore` list in `.cargo/audit.toml`), or waiting for Arti to move to rsa 0.10, is a maintainer decision. Arti also adds 4 "unmaintained" warnings (bincode, chrono, humantime, paste). Building without built-in Tor (`--no-default-features`, external `--tor` only) avoids all of these.

The desktop app (`crates/agora-desktop`, its own lockfile, 766 crates): **0 vulnerabilities, 14 "unmaintained" warnings**, all inside GPUI's tree: async-std, instant, paste, pin-utils, proc-macro-error2, rustls-pemfile, rustybuzz, ttf-parser, zbus_names, zvariant, zvariant_derive. None has a fixed upgrade; they are build-time or local-rendering code, not in the network path. With built-in Tor enabled (2026-12-10) the desktop tree has 1008 crates and the same 2 Arti advisories as above.

## Static analysis

`cargo clippy --workspace --all-targets -- -D warnings`: clean. `cd crates/agora-desktop && cargo clippy -- -D warnings`: clean.

## Side-channel review

| channel | mitigation | evidence |
|---|---|---|
| Tor timing correlation | timestamp fuzz, publish jitter, randomized persona-switch delay, per-persona circuits | tor.rs isolation test |
| Cross-persona leaks | HKDF personas, random isolation tokens, repair on the owner's circuit, no shared metadata | tor.rs |
| Timestamp spoofing | relay future/backdate windows; age from relay-receipt quorum | redteam_relay.rs, sim "sleepers" |
| Device forensics | Argon2id + XChaCha20-Poly1305 store, atomic writes, zeroized secrets, panic-wipe, stdin bodies | store tests |
| Link previews | none fetched; tracking stripped; punycode hosts | links tests, fuzz |
| Plugin boundary | WASM without imports; fuel and memory caps | plugin tests, fuzz |
| Media metadata | sandboxed re-encode; MP4 box zeroing; verification | media tests |
| DNS / clearnet | remote DNS only, loopback-only dev transport | leak_audit.rs, no_sockets.rs |
| Lurker profiling (lists, directories, search) | fresh isolation token per object/query, no persona, opt-in server search, local BM25 | leak_audit.rs (discovery), journey.rs |
| Invite trust injection | anchors and hide-lists only from a verified current moderator | journey.rs, api tests |
| Backup compromise | random-code kits, Shamir k-of-n, burners excluded | recovery tests, journey.rs |
| Hostile relay | PoW demand capped at 24 bits; invalid events mark the relay as misbehaving | client tests |

Residual risks are documented in THREAT_MODEL.md.

## Signed release

`scripts/release.sh` built and signed v0.3.0: `agora` and `agora-desktop` (both with built-in Tor), `agora-relay` (with the web viewer), `agora-media-worker` and `agora-release`. It is published as a GitHub release with SHA256SUMS and SHA256SUMS.sig. The published files were downloaded again and `agora-release verify` accepted them against the key in RELEASES.md: signature valid, 5 artifacts verified. The full checks above (tests, clippy, simulator, fuzzing) were run on the released tree. The one exception is `cargo audit`: it reports the 2 open Arti advisories described under Dependencies.
