# Performance on low-end devices

Agora's client has to work on budget phones. This document records **measured** numbers for the real client code under phone-class limits, and states what was and wasn't measured.

## Method

`scripts/lowend-bench.sh` does two things:

1. **Builds a large community.** It generates a fully signed community and stores it in an encrypted store with the real Argon2id parameters. This step isn't timed.
   * 400 accounts aged 1–90 days
   * 3,000 posts and 12,000 threaded comments
   * about 60,000 votes
   * 74,821 events in total, a 54 MB store
2. **Runs the client under limits.** It runs the real client library (`lowend-bench run`) and the real browser UI (`agora ui`) inside a systemd cgroup scope:
   * **1 CPU** (`AllowedCPUs=0`), throttled to **25 % of one desktop core** (`CPUQuota=25%`). That's roughly the single-thread speed of a budget phone's Cortex-A53/A55 core.
   * **256 MiB of RAM**, no swap (`MemoryMax=256M`, `MemorySwapMax=0`). The process is killed if it goes over.

This 75k-event cache is a **stress case**: about twice the default cache cap of 32 MiB (estimated), and four times the data-saver cap of 16 MiB.

Run it yourself: `scripts/lowend-bench.sh`, or `scripts/lowend-bench.sh 15%` for an even slower device.

## Results (2026-12-09, 25 % of one core, 256 MiB)

| operation | time / size |
|---|---|
| unlock store (Argon2id 19 MiB, decrypt, parse 75k events) | 2.0 s |
| first feed (builds the trust model: PageRank over 60k votes, clustering) | 0.60 s |
| feed again: Hot / Best / Top / Rising / New | 0.10 s each |
| comment thread | 0.09 s |
| proof-of-work per post, mean of 10: 8 / 16 (new account) / 18 (new community) bits | 0.1 ms / 11 ms / 98 ms |
| save the store (streaming encryption) | 0.51 s |
| memory after unlocking / peak | 131 MiB / 191 MiB |
| **browser UI**: first feed page / again / thread page | 0.56 s / 0.10–0.18 s / 0.11 s |
| page weight: feed of 25 posts / thread / stylesheet | 63 KB / 11 KB / 3.7 KB, all local (never sent over the network) |
| media requests on a text-only (data-saver) page | **0** |

## What the benchmark changed

The first run found two real problems, and both are fixed:

1. **Saving a large cache was killed** at 256 MiB. The store was serialized to one JSON buffer and then encrypted in one piece, so it existed three times in memory.
   * The store format is now v2: STREAM-encrypted 64 KiB chunks that are written and read as the data is serialized.
   * Truncating, reordering or tampering with chunks is detected.
   * v1 stores are still read and are upgraded on the next save.
2. **Every feed view rebuilt the trust model**, about 0.6 s each.
   * The model is now cached per community.
   * The cache is invalidated when events, personas, trusted keys or the fork view change, and expires after 5 minutes so account ages advance.
   * Warm feeds dropped about 6×.

In addition, the default cache budget dropped from 64 MiB to 32 MiB, and data-saver mode caps it at 16 MiB.

## Data saver

* Data-saver mode never downloads images or video unless you tap "load". The UI test (`tests/web_ui.rs`) checks that no `<img>` is rendered, and the benchmark counts 0 media requests on a text-only page.
* The cache cap shrinks to 16 MiB.
* Thumbnails are hidden.
* Feed pages lazy-load images below the first six.

## Built-in Tor (Arti): size and start-up

Measured 2026-12-10 on x86-64, release builds:

| | without built-in Tor | with built-in Tor (default) |
|---|---|---|
| `agora` CLI + browser UI | 8.0 MB | 18.0 MB |
| `libagora_ffi.so` | n/a | 14.6 MB |

* **Cold bootstrap** (empty `<store>.arti/`): 9.4 s on a home connection. In the E2E tests it took 10–40 s, while also publishing two onion services. It downloads about 2–3 MB of directory data (consensus and microdescriptors), which matters on metered mobile data.
* **Warm start** reuses the cached directory, and the client is usable as soon as a circuit is built. Until then, the app reads the encrypted cache and queues actions, as with the managed Tor.
* **Memory:** Arti keeps the directory in memory (tens of MiB). It wasn't measured under the 256 MiB cgroup yet. Low-memory phones that already run Orbot can use `"network":"tor"` instead.
* **Battery and background:** circuits stay open while a session lives. Mobile apps should close the session (or let the OS) when idle; the next start is a warm start.
* Commands that don't touch the network (`init`, `feed`, `show`, `saved`, …) never start Tor (tested in `embedded_tor.rs`).

## What was not measured

* No physical phone, ARM build or ARM emulator was available in this environment, so the figures come from a throttled x86 core.
* **Proof-of-work.** The x86 core uses SHA-NI; ARMv8 phones have SHA-256 instructions too (`sha2` uses them on aarch64). Per-clock throughput is in the same range, but this wasn't measured.
* **Android.** Agora is plain Rust with no platform code except the media sandbox, which needs Linux seccomp and Landlock (available on Android ≥ 13 kernels). It *should* run under Termux, alongside Termux's `tor` package, but this hasn't been tested.
* **No native app.** A native mobile app would embed `agora-client`; one doesn't exist yet.


## ARM64 build check

The workspace cross-compiles to `aarch64-unknown-linux-musl` using only the clang and lld already installed (static binaries: `agora`, `agora-media-worker`, `lowend-bench`):

```sh
rustup target add aarch64-unknown-linux-musl
printf '#!/bin/sh\nexec clang --target=aarch64-linux-musl "$@"\n' > /tmp/cc-arm && chmod +x /tmp/cc-arm
CC_aarch64_unknown_linux_musl=/tmp/cc-arm AR_aarch64_unknown_linux_musl=llvm-ar \
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS='-C linker-flavor=ld.lld' \
cargo build --release --target aarch64-unknown-linux-musl -p agora-cli -p agora-media -p agora-e2e \
  --bin agora --bin agora-media-worker --bin lowend-bench
```

This found and fixed a glibc-only type in the media sandbox's rlimit code, which broke musl and Android (bionic) builds. The ARM binaries have **not been run**: there was no ARM device or emulator here. To measure on a phone, copy them to an ARM64 Linux device or Termux and run `lowend-bench gen` then `lowend-bench run`.
