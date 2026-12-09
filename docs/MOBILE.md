# Embedding Agora (Android, iOS, other languages)

`crates/agora-ffi` exposes the whole client through a small C ABI. JSON goes in and JSON comes out,
over the same core as the CLI, the browser UI and the desktop app, so every invariant still holds:
Tor only, one isolation token per persona, encrypted store, media parsed only in the sandbox worker.

```c
#include "agora.h"   /* crates/agora-ffi/include/agora.h */
char *err = NULL;
AgoraSession *s = agora_session_new("{\"store\":\"/data/.../agora.store\",\"network\":\"tor\",\"socks\":\"127.0.0.1:9050\"}", &err);
char *r = agora_call(s, "{\"op\":\"status\"}");   /* {"ok":{...}} or {"error":"..."} */
agora_string_free(r);
agora_session_free(s);                            /* saves and locks */
```

* Calls block. Run them off the UI thread. A session is thread-safe.
* Strings are UTF-8. Free every returned string with `agora_string_free`.
* Panics never cross the boundary; they come back as `{"error":"internal error"}`.
* `network`: `tor` uses an existing SOCKS port (Orbot on Android, Tor.framework on iOS, or a system Tor); `managed` starts a `tor` binary itself; `loopback` is for tests only.
* While Tor bootstraps (`status.tor_progress < 100`) the app can read the local cache. Posts, comments and votes are signed and queued, then sent once Tor is ready.

## Operations

| op | arguments | result |
|---|---|---|
| `status` | | `exists, unlocked, online, tor_progress, outbox` |
| `create` | `pass` (8+ chars) | `pubkey` |
| `unlock`, `lock` | `pass` | |
| `restore_kit` | `pass, kit, code` | `personas` |
| `restore_shards` | `pass, shards: [...]` | `personas` |
| `personas`, `new_persona`, `use_persona` | `label, burner` / `index` | |
| `communities`, `community` | `community` | names, charter, acting persona |
| `feed` | `community, sort, limit` | `items[]` (title, body, score, comments, label, link as text) |
| `thread` | `post` | comment tree |
| `post`, `comment`, `vote` | `community, title, body, link` / `parent, body` / `target, dir` | `id, accepted, queued` |
| `sync` | | `new_events` |
| `preview_link`, `open_link` | `link` | invite details / joined, verified |
| `open_invite_file` | `json` | joined, imported |
| `invite` | `community` | `uri, qr_svg, trusted` |
| `search`, `search_remote` | `q` | local hits / verified remote events |
| `discover` | | directory entries (with join links), recommendations |
| `follow_directory`, `follow_list`, `mute` | `author, d` / `author, d, action` / `pubkey, undo` | |
| `separate_identity` | `community, burner` | new persona index |
| `recovery_kit`, `recovery_shards` | none / `k, n` | kit + code (+ QR) / shards |
| `settings`, `set` | `text_only, remote_search, data_saver, strip_audio, send_delay_mean_secs` | |

## Building for Android

```sh
rustup target add aarch64-linux-android
cargo install cargo-ndk
cargo ndk -t arm64-v8a -o app/src/main/jniLibs build --release -p agora-ffi
```

Ship `agora-media-worker` as an executable in the APK's native-lib directory (media uploads need it;
text works without it).

**Not yet done:** there is no Android or iOS UI, and the library hasn't been run on a phone (see
AGENTS.md, "Known gaps"). The tests in `crates/agora-ffi` and `crates/agora-e2e/tests/app_api.rs`
check the ABI from C, under the network-leak shim.
