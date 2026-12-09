# Agora desktop (GPUI)

A native desktop client written with [GPUI](https://www.gpui.rs) (the toolkit behind Zed). It runs on
the same `agora_client::api::Session` as the C library. It is text-first and lightweight:
communities, feeds and threads, posting, commenting and voting, invites with QR codes, discovery,
search, recovery kits and pieces, separate and burner identities, and privacy settings.

## Build and run

GPUI pulls in about 1000 crates and a display stack, so the desktop app is **outside the core
workspace** (it has its own `Cargo.lock`):

```sh
# Linux: needs the usual GPUI dependencies (libxkbcommon, wayland/x11, vulkan drivers, fontconfig)
cd crates/agora-desktop
cargo build --release
./target/release/agora-desktop                        # store: $XDG_DATA_HOME/agora/agora.store
./target/release/agora-desktop --tor 127.0.0.1:9150   # use an existing Tor (here: Tor Browser's)
./target/release/agora-desktop --managed-tor          # start an installed 'tor' program instead
```

With no flags (and no `AGORA_TOR`), the app uses its **built-in Tor** (Arti): nothing else to
install. Its state lives in `<store>.arti/`. The first screen creates the identity, or unlocks or restores it.
You can read the local cache right away while Tor connects; actions are queued until it is ready.

## Privacy properties

* GPUI's HTTP client is replaced by `BlockedHttpClient`. The app never loads remote images or SVGs,
  never opens URLs, and shows links as text. `agora-e2e/tests/no_sockets.rs` checks this statically.
* QR codes are painted from a locally computed matrix (no image loader).
* Passphrase and recovery-code fields are masked and refuse copy/cut.
* Under the LD_PRELOAD leak shim, launching the app makes only local Unix-socket connections
  (Wayland, X11, D-Bus): no IP connections and no DNS. All network traffic comes from the client
  core, and the leak audits cover that.
* Media attachments are not displayed yet (the app says so and points to `agora ui`).

## Dependency notes

* `vendor/xattr`: xattr 0.2.3 patched for current libc (see `vendor/README.md`).
* `cargo audit` on the desktop lockfile: 0 vulnerabilities and 14 "unmaintained" warnings, all inside
  GPUI's own dependency tree (font shaping, D-Bus, async-std, ...). None is in the network path,
  which GPUI doesn't use here.
* `src/input.rs` is adapted from GPUI's Apache-2.0 text-input example.
