# AGENTS.md: working on Agora

This file is for coding agents (and humans) who change this repository. Read it before you edit anything. User-facing docs are in [README.md](README.md); the protocol and security reasoning are in [docs/](docs/).

## 1. What Agora is

An anonymous, censorship-resistant, Reddit-style community platform in Rust, built on **Nostr** events and run over **Tor**.

* **Clients** hold every key on the device, keep an encrypted local cache, rank feeds locally, and talk to several relays at once with failover and repair.
* **Relays** (\`agora-relay\`) store signed events and media (Blossom), enforce PoW, rate limits and operator policy, and screen uploads against hash lists. Relays are untrusted: everything that matters is signed and verified on the client.
* **Governance** lives in signed events: a community's charter names an m-of-n moderator set, and moderation is a public, signed log that the client evaluates itself.

The product promises in README.md, and the threat model in docs/THREAT_MODEL.md, are the specification. A change that weakens one of the invariants below is a bug, even if every test passes.

## 2. Invariants (never break these)

1. **No clearnet in privacy mode.** All network I/O goes through \`agora_net::Transport\`. Production uses the built-in Tor (\`agora_net::embedded::EmbeddedTor\`, Arti, feature \`embedded-tor\`, on by default in \`agora\`, \`agora-ffi\` and \`agora-desktop\`) or \`TorSocks\` (\`--tor\`, \`AGORA_TOR\`). \`Loopback\` (\`--dev-loopback\`, \`Network::LoopbackDev\`) refuses anything except this machine and is for development and tests only. Never open a socket directly in client code: \`agora-e2e/tests/no_sockets.rs\` statically scans for socket APIs and \`leak_audit.rs\` runs the real binaries under an LD_PRELOAD shim (\`tools/leakcheck/leakcheck.c\`) that records every connect. The only exception is marked \`// leak-check: allow\` (the media worker's sandbox-escape probe, which must be denied). Do not add new exceptions.
2. **Per-persona isolation.** Each persona has its own keys and its own Tor isolation token (\`iso\`), and every request made for a persona (publish, sync, media, repair) must use that persona's token. Nothing may link personas: no shared media fetches, no shared timing, no shared identifiers in events. Lookups that could profile a lurker (label lists, directories, server search, Nostr feeds) use a fresh or dedicated token, never a persona's, and are never signed. Burner personas are never derived from the seed and never enter a recovery kit or shard.
3. **No PII anywhere.** No email, phone, names, device ids, locale, or precise clocks in events. \`created_at\` is blurred (\`timestamp_fuzz_secs\`) or set to the delayed-send time.
4. **Media is untrusted and is only parsed in the sandbox.** Decoding, sanitizing and hashing happen in \`agora-media-worker\` (seccomp + Landlock + rlimits, see \`crates/agora-media/src/lockdown.rs\`), called through \`agora_media::sandboxed\`. Never call a decoder in the client or relay process. Sanitizers are allowlists: anything unknown is removed or the file is rejected, and every output is re-checked with \`check_clean\`.
5. **Everything at rest is encrypted.** The store (\`agora-client/src/store.rs\`, format "AGORA-STORE-2": Argon2id + XChaCha20-Poly1305 STREAM, 64 KiB chunks) is the only thing written to disk. Do not write caches, logs, temp files or media to disk unencrypted. Secrets use \`zeroize\`.
6. **Relays are untrusted.** Verify signatures, PoW and ids on everything received; never trust relay-provided ordering, counts or timestamps for ranking or moderation decisions.
7. **Ranking and trust stay on the device.** No server-side profiling, no "read" telemetry, nothing sent that reveals what a user viewed or how they ranked it.
8. **The browser UI stays locked down.** Loopback only; one-time token login; Host check; CSRF token and Origin check on every POST (multipart handlers check CSRF inside the handler); strict CSP with **no JavaScript** and nothing loaded from other origins; links shown as text only. Media is fetched by Agora over Tor and served same-origin with a sandbox CSP. Any new route must go through the \`guard\` and \`harden\` middleware in \`crates/agora-cli/src/web.rs\`.
9. **Plugins are sandboxed WASM** with fuel and memory caps and no imports for network, files or keys. User-provided theme values are validated (accent must be \`#rrggbb\`).
10. **No panics on untrusted input.** Parsers return errors. New parsers of untrusted bytes need a fuzz target (section 6).
11. **Real implementation only.** No stubbed security paths, no fake boundaries, no "TODO: verify". If something can't be built or verified here, document it as a residual risk in docs/THREAT_MODEL.md instead of pretending.

## 3. Repository map

| path | what it is |
|---|---|
| \`crates/agora-proto\` | Nostr event model (NIP-01), BIP-340 Schnorr keys (k256), NIP-13 PoW, filters (+ NIP-50 \`search\`), wire messages, event kinds (\`kinds.rs\`), the community data model (\`model.rs\`), signed discovery objects (\`social.rs\`: label lists 4565, directories 4566, starter packs 4567, \`agora://\` links) |
| \`crates/agora-core\` | Pure logic, no I/O: governance (charters, m-of-n, mod-state evaluation, fork view, charter-adopted lists), trust (personalized PageRank, age ramp, cluster dampening, report caps), ranking (Hot/Best/Top/Rising/New), feed-rule DSL, WASM plugin host, label-list evaluation (\`labels.rs\`), BM25 local search (\`search.rs\`), on-device recommendations (\`recommend.rs\`) |
| \`crates/agora-media\` | Image and MP4 sanitizing (allowlists), perceptual hash, sandboxed worker binary \`agora-media-worker\`, sandbox lockdown |
| \`crates/agora-net\` | The swappable transport: \`Transport\` trait, \`TorSocks\`, \`Loopback\`, \`embedded.rs\` built-in Tor (Arti; feature \`embedded-tor\`), \`LoopbackOrTor\` (relay-side viewer reads); WebSocket and HTTP clients over any transport; \`tor.rs\` managed Tor launcher (bootstrap progress) |
| \`crates/agora-relay\` | Relay + Blossom media server: SQLite storage (+ FTS5 NIP-50 search, replaceable kinds), policy (PoW, kinds, sizes, storage caps), rate limits, operator admin, hash-list screening (\`screening.rs\`: \`hashlist_dir\`, \`screen_command\` hook), \`/health\`, the one-command node (\`node.rs\`: \`agora-relay node up/init/status\` with a managed Tor onion service; \`init --text-only\` seed nodes; \`up --demo\`), \`demo.rs\` (signed demo community; \`agora-relay demo\`), \`agora-relay viewer\` |
| \`crates/agora-viewer\` | Read-only public web viewer (\`/v/…\`: communities, threads, reply permalinks, mod logs). No JavaScript, strict CSP, verifies everything through the client \`Pool\`; served by relays (\`[viewer]\`) or standalone |
| \`crates/agora-client\` | The client library: \`Agora\` (\`app.rs\`; product features in \`app/discovery.rs\`: offline mode, burner and per-community personas, label lists and mutes, directories, invites and starter packs, local and remote search, recommendations, Nostr feeds), \`recovery.rs\` (kits, Shamir shards), \`qr.rs\`, \`api.rs\` (JSON \`Session\` for apps), encrypted store, keystore and personas, relay pool with failover/repair, media fetch/upload, link sanitizer, themes |
| \`crates/agora-cli\` | The \`agora\` binary (\`main.rs\`, clap) and the browser UI (\`web.rs\`, axum, \`agora ui\`; onboarding, discovery, search, lists, recovery routes in \`web/product.rs\`) |
| \`crates/agora-ffi\` | C ABI (\`include/agora.h\`): \`agora_session_new\` / \`agora_call\` / \`agora_string_free\` / \`agora_session_free\` over \`agora_client::api::Session\` (JSON ops; see docs/MOBILE.md) |
| \`crates/agora-desktop\` | Native GPUI desktop client. **Not in the workspace** (own \`[workspace]\` and lockfile, edition 2024, vendored \`xattr\` patch). Uses \`api::Session\` and \`BlockedHttpClient\`, and no URI/URL APIs (docs/DESKTOP.md) |
| \`deploy/\` | \`agora-node.service\`: hardened systemd unit for \`agora-relay node up\` |
| \`crates/agora-release\` | Ed25519 signing and verification of release artifacts |
| \`crates/agora-sim\` | Red-team simulator (spam bursts, astroturf rings, sleepers, burying, framing, report floods) |
| \`crates/agora-e2e\` | End-to-end tests against real relay processes, real Tor, leak audits, and \`lowend-bench\` |
| \`fuzz/\` | cargo-fuzz targets for protocol, rules, plugins, links/themes, trust, Blossom auth, social (invites, lists, directories, search), recovery |
| \`crates/agora-media/fuzz/\` | cargo-fuzz targets for media (image sanitize, MP4, check_clean, pHash) |
| \`docs/\` | PROTOCOL, THREAT_MODEL, SECURITY_AUDIT, OPERATING, RELEASES, PERFORMANCE, DESKTOP, MOBILE |
| \`scripts/\` | \`release.sh\` (build + sign \`dist/\`), \`lowend-bench.sh\` (phone-class benchmark) |
| \`tools/leakcheck/\` | LD_PRELOAD connect() recorder used by the leak audit |

Dependency direction: \`proto\` ← \`core\` ← \`client\` ← \`cli\`; \`net\` and \`media\` are used by \`client\` and \`relay\`. \`core\` must stay free of I/O so it can be fuzzed and simulated.

## 4. Build, test, check

Rust stable (edition 2021). Optional tools: \`tor\` (real-Tor E2E), \`ffmpeg\`/\`ffprobe\` with libx264/libx265/aac (MP4 tests; they skip with a message if missing), nightly + \`cargo-fuzz\` (fuzzing), \`cargo-audit\`, systemd user scopes (\`lowend-bench.sh\`).

\`\`\`sh
cargo build --workspace
cargo test --workspace --no-fail-fast          # everything; real-Tor E2E runs if tor is installed
AGORA_SKIP_TOR=1 cargo test --workspace        # offline
cargo clippy --workspace --all-targets -- -D warnings   # must be clean
cargo run --release -p agora-sim -- 5          # red team over 5 seeds; must report 0 failures
cargo audit                                    # must report 0 vulnerabilities

cargo +nightly fuzz run event_json -- -max_total_time=60            # root targets: see fuzz/fuzz_targets
(cd crates/agora-media && cargo +nightly fuzz run fuzz_mp4 -- -max_total_time=60)
cargo test -p agora-e2e --test fuzz_seeds -- --ignored              # regenerate seed corpora

cargo test -p agora-e2e --test journey         # cold-start product journey
cargo +nightly fuzz run social -- -max_total_time=60     # links, packs, lists, directories, FTS query builder
cargo +nightly fuzz run recovery -- -max_total_time=60   # kits, codes, shards, list entries, local search

(cd crates/agora-desktop && cargo build --release && cargo clippy -- -D warnings && cargo audit)   # desktop app (own lockfile)
cargo build --release -p agora-ffi             # libagora_ffi.{so,a}; header in crates/agora-ffi/include/agora.h
agora-relay node up --dir /tmp/node --no-tor   # local community node (drop --no-tor for the onion service)

scripts/lowend-bench.sh                        # 1 CPU, 25% quota, 256 MiB, no swap
scripts/release.sh ~/.agora-release.key        # build + sign dist/ (maintainer only)
\`\`\`

The full suite takes about two minutes (the 3 ignored tests are seed generators). Before declaring work done, run tests, clippy and, if you touched \`agora-core\` trust/ranking/governance, the simulator.

**ARM64 / Android:** the workspace cross-compiles to \`aarch64-unknown-linux-musl\` with clang + lld; the exact command is in docs/PERFORMANCE.md. Keep code portable across glibc, musl and bionic (e.g. \`libc\` types differ: see \`RlimitResource\` in \`lockdown.rs\`). The ARM binaries have not yet been run on real hardware.

### Environment variables

| variable | effect |
|---|---|
| \`AGORA_STORE\` | path of the encrypted store (default \`agora.store\`) |
| \`AGORA_PASSPHRASE\` | passphrase for non-interactive use (tests, scripts) |
| \`AGORA_TOR\` | Tor SOCKS address (default 127.0.0.1:9050) |
| \`AGORA_SKIP_TOR\` | skip the real-Tor E2E test |
| \`AGORA_RECOVERY_CODE\` | recovery code for \`agora recovery restore-kit\` (non-interactive) |

## 5. Test map: where things are proven

| test | proves |
|---|---|
| \`agora-e2e/tests/failover.rs\` | Several relays, full user and moderation flows, a relay killed mid-flight (deterministically, at the 3rd publish), seamless failover, repair of the restarted relay |
| \`agora-e2e/tests/tor.rs\` | The same over real Tor onion services |
| \`agora-e2e/tests/journey.rs\` | The cold-start product journey: browser onboarding with a moderator-verified invite, directory, local and server search, join from results, a filter list hides a spammer, post/comment/vote, moderation, recovery kit, device loss and restore, \`agora-relay node init/up\` (health, caps, hash-list drop-in), the charter adds the node, the original relay is killed, failover |
| \`agora-e2e/tests/app_api.rs\` | \`api::Session\` (the desktop app's API) against a real relay; a C program on \`libagora_ffi\` under the leak shim |
| \`agora-relay/tests/discovery.rs\` | Replaceable kinds, FTS5 search and injection, storage cap still admits governance when full |
| \`agora-e2e/tests/viewer.rs\` | Web viewer: a fresh session opens a reply permalink 8 levels deep in a 60+ comment thread (highlight, ancestors, direct children, full-thread expansion); relays serving altered events are never rendered; failover; XSS/BiDi/CSP; text-only seed node refuses uploads; \`agora-relay demo\` + app join + failover |
| \`agora-e2e/tests/embedded_tor.rs\` | Built-in Tor with no tor daemon or SOCKS port on the client: full flow and failover over onion relays; the CLI under the leak shim only connects to Tor relays from the consensus/fallbacks, no DNS, no loopback |
| \`agora-e2e/tests/leak_audit.rs\` | CLI and UI binaries make no connection except to the Tor proxy (LD_PRELOAD shim), including browser onboarding and every discovery flow (at least 6 isolation tokens) |
| \`agora-e2e/tests/no_sockets.rs\` | No direct socket APIs in client code (static scan); the desktop app installs \`BlockedHttpClient\` and uses no URL/URI-loading API |
| \`agora-e2e/tests/web_ui.rs\` | Browser UI flows and hardening (CSRF, Host, Origin, CSP, token login), media fallback by hash, themes and plugins |
| \`agora-e2e/tests/privacy_modes.rs\` | Delayed sending (no early delivery, \`created_at\` = send time) and audio stripping on a real H.264 + AAC upload |
| \`agora-media/tests/*\` | Metadata removal per format, MP4 allowlists with real ffmpeg x264/x265 files, sandbox escape attempts killed, hash-list matching |
| \`agora-client\` unit tests | Store format (truncation, reordering, tampering, v1 upgrade), personas, links, themes, recovery kits and shards, QR, API |
| \`agora-core\` unit tests | Governance, trust, ranking, rules, plugin limits, label lists, search, recommendations |
| \`agora-sim\` | Attacks fail and honest users aren't framed, across seeds |

When you add a feature, add the test that proves the promise, at the level where the promise is made: a privacy claim gets an E2E or leak test, not only a unit test.

## 6. How to make common changes

**New event kind.** Add the constant in \`agora-proto/src/kinds.rs\` (and \`STORED\` if relays should keep it), parse and validate it in \`model.rs\`, decide relay policy in \`agora-relay/src/policy.rs\` (PoW bits, size), handle it in \`agora-client/src/app.rs\`, document it in docs/PROTOCOL.md, and extend the \`event_json\` fuzz target if it has new parsing.

**New parser of untrusted bytes.** Return \`Result\`, never panic, bound every allocation by input size and explicit limits, and add a fuzz target. Run it for at least a few minutes and record the result in docs/SECURITY_AUDIT.md.

**Media formats.** Extend the allowlists in \`crates/agora-media\` (\`mp4.rs\` codecs/boxes/NALs, \`raster.rs\` images). Anything not understood must be zeroed or rejected. Update \`check_clean\` to detect the new leak, add a real-file test, and run \`fuzz_mp4\` / \`fuzz_sanitize_image\`. Worker protocol changes must stay backward compatible (new op numbers, validated flag bytes).

**Settings.** Add the field to \`Settings\` in \`store.rs\` with a serde default so old stores still load, wire it into the CLI (\`SettingsCmd\`) and the UI settings page, and document it in the README "Everyday tasks" table.

**Store format.** Never break reading existing stores. Bump the magic for incompatible changes and keep the old reader (see how v1 is upgraded on save). Keep a tamper/truncation test.

**Viewer pages** (\`crates/agora-viewer\`): GET only, no side effects, every untrusted string through \`agora_client::html::esc\`, nothing loaded from anywhere (CSP has no \`script-src\`, \`img-src 'none'\`). Fetch through \`fetch.rs\` (the \`Pool\` verifies), never trust relay order or counts, and keep the banner honest about clearnet vs. onion.

**UI routes.** Add to the router in \`web.rs\`; GET handlers must have no side effects; POST handlers take the CSRF field; output is HTML-escaped with \`esc\`; no inline scripts or styles (CSP forbids them), no external resources.

**Trust, ranking, anti-abuse.** Change \`agora-core\`, then run \`agora-sim\` across several seeds. A defense that lets attackers suppress honest users (framing, report floods, false clustering) is a regression, even if it stops the attack.

**Discovery objects and invites.** New fields go in \`agora-proto/src/social.rs\` (bounded, clipped, never panic). Extend the \`social\` fuzz target and the seeds in \`fuzz_seeds.rs\`. Keep the rule that trust from a starter pack needs a *verified current moderator* signature (\`accept_pack\` in \`app/discovery.rs\`).

**App API ops.** Add the op to \`agora-client/src/api.rs\` (JSON in and out, errors as strings), document it in docs/MOBILE.md, use it from \`agora-desktop\` if it has UI, and extend \`app_api.rs\` if it touches the network.

**Networking.** New transports implement \`agora_net::Transport\`. Nothing above \`agora-net\` may know which transport is in use, except for the persona isolation token.

## 7. Conventions

* Format with \`rustfmt\`; clippy with \`-D warnings\` must be clean. Prefer type aliases over complex inline types.
* Errors: \`thiserror\` in libraries, \`anyhow\` in binaries. No \`unwrap()\` on untrusted data.
* Keep dependencies few and audited; each new one needs a reason. Prefer pure Rust; no new C in the media path without a very strong reason (it runs on hostile input).
* Docs are part of the change: update PROTOCOL / THREAT_MODEL / SECURITY_AUDIT / README when behavior or guarantees change. State residual risks plainly.
* Commits: one logical change each, imperative subject, body explaining why. Don't commit \`target/\`, \`dist/\`, stores, keys, or anything secret. The release signing key (\`~/.agora-release.key\`) never enters the repo; its public half is in docs/RELEASES.md.
* Releases: bump \`workspace.package.version\`, run the full checks, \`scripts/release.sh\`, verify with \`agora-release verify dist <pubkey>\`, tag \`vX.Y.Z\`, upload \`dist/*\` including \`SHA256SUMS\` and \`SHA256SUMS.sig\`.

## 8. Known gaps and open work

* **No run on real phones or ARM yet.** Low-end numbers come from a throttled x86 cgroup (docs/PERFORMANCE.md). ARM64 builds compile but haven't been executed; Termux is untested.
* **No phone app UI.** \`agora-ffi\` exposes everything over a C ABI (docs/MOBILE.md), but no Android/iOS front-end exists and the library hasn't run on a phone.
* **Desktop app (GPUI):** text-first; media attachments aren't displayed (it points to \`agora ui\`); no automated click-through test (the core it calls is covered by \`app_api.rs\`; launch was checked by hand under the leak shim). It is built outside the workspace, so \`cargo test --workspace\` doesn't build it. Its dependency tree has 14 "unmaintained" advisories (0 vulnerabilities).
* **Managed and built-in Tor state** (\`<store>.tor/\`, \`<store>.arti/\`) is not inside the encrypted store (THREAT_MODEL "Onboarding and the managed Tor").
* **Server search** shows the search words to relays (opt-in; never who searched).
* **Media content isn't re-encoded for video.** All metadata channels are removed or zeroed; pixels and (unless removed) audio are kept. Images are re-encoded. AAC-internal fill/data elements aren't parsed; "Remove sound" drops the audio entirely.
* **Timing correlation** is reduced (persona-switch delay, delayed sending, jitter) but not eliminated against an observer of both the user's uplink and the relay. No cover traffic.
* **Built-in Tor has no bridge configuration yet** (no help where Tor is blocked; use \`--tor\` with a bridged Tor). Nodes still publish onion services with C tor (its PoW defences).
* **The web viewer over clearnet is not anonymous for readers** (it says so on every page); it is a convenience for people who haven't installed the app.
* Writing style (stylometry) is out of scope.

See docs/THREAT_MODEL.md for the full list of residual risks.
