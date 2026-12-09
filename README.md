# Agora

**Online communities where nobody — not even the people running the servers — knows who you are.**

Agora is like Reddit: you join communities, post text, links, images, GIFs and videos, comment, upvote and downvote, and save posts for later. The difference is what's underneath:

* 🕶️ **You're anonymous.** No email, no phone number, no account sign-up. Your identity is a key that lives only on your device, and every connection goes through [Tor](https://www.torproject.org/), so servers never see your IP address.
* 🎭 **You can have several personas** (say, "work" and "hobbies") that no one can link to each other.
* 🧹 **Your photos don't give you away.** Location, camera model and other hidden data are removed from images and videos before they leave your device.
* 🛡️ **Nobody can switch it off.** Each community lives on several independent servers. If one is shut down, seized or censored, the app quietly switches to another, then restores the missing posts.
* ⚖️ **Moderation is fair and visible.** Every moderator action is public and signed. You can appeal. One pressured moderator can't take over a community, because other moderators can overrule them.
* 🚪 **Start in seconds.** Open the app, choose a passphrase, paste an invite (or a QR code) and you're reading. No sign-up, and no wait for Tor: you can read straight away while the private connection starts.
* 🧭 **Find communities without a central index.** Signed invites, community directories anyone can publish, local search, optional private server search, and suggestions worked out on your own device.
* 🔑 **Don't lose your identity.** A recovery kit plus a short code, or pieces split between friends or devices. No email, no phone, no cloud.
* 🤖 **Bots don't win.** Ranking happens on *your* device. It gives more weight to established, trusted members and treats a swarm of coordinated bots as a single voice. Our attack simulations show spam floods, vote brigades and fake report campaigns all fail.

> **Status:** early software (v0.2.0). Three ways to use it: a private page in your web browser (`agora ui`), a native desktop app (`agora-desktop`, see [DESKTOP](docs/DESKTOP.md)), or the terminal. A C library (`agora-ffi`, see [MOBILE](docs/MOBILE.md)) lets phone apps embed the same core, but there is no phone app yet. Signed Linux x86-64 binaries (including `agora-desktop`) are published; ARM64 builds compile but haven't been run on phones.

---

## Get started in 5 minutes

### 1. Look around first (30 seconds, nothing to install)

Somebody running an Agora server may have sent you a web link like `https://example.org/v/r/…`. Open it in any browser: it's a **read-only view** of a real community. There is no account and no JavaScript, and the page loads nothing from anywhere else. A banner tells you honestly that reading over the regular web is **not anonymous** (the server sees your IP). The **Open in Agora** box hands you the community link for the app, which joins privately over Tor.

Or run the demo on your own machine. It starts two servers with a real community (a 60-comment discussion, a public mod log with a removal, an appeal and a ban), the web viewer, and an invite:

```sh
agora-relay demo            # then open the printed http://127.0.0.1:7780/v/ link
```

Press Enter to stop one of the two servers and watch everything keep working from the other.

### 2. Get Agora

Download the [latest release](https://github.com/Jitheswar/agora/releases/latest) and check its signature (see [RELEASES](docs/RELEASES.md)), or build it yourself with [Rust](https://rustup.rs):

```sh
git clone https://github.com/Jitheswar/agora && cd agora
cargo build --release
sudo cp target/release/agora target/release/agora-media-worker /usr/local/bin/
```

`agora-media-worker` is the sandboxed helper that cleans images and videos; keep it next to `agora`.

### 3. Open the app

```sh
agora ui
```

This prints a link like `http://127.0.0.1:41234/login?t=…`. Open it in your browser. **Tor is built in**: there's nothing else to install, and the first connection takes a few seconds (10–30 s on a typical connection; later starts are faster). If you already run Tor, `--tor 127.0.0.1:9050` (or `9150` for Tor Browser) uses it instead, and `--managed-tor` starts your installed `tor` program.

The first page asks for one thing: a **passphrase** that locks Agora on this device. A strong one is suggested for you. Paste an **invite link** if someone sent you one, and you're in: your anonymous identity is created on your device, and you can read immediately, even while the private connection is still starting. Anything you post meanwhile is sent once it's ready.

Then, from the menu:

* **Discover:** open invites (`agora://invite/…` links, QR codes or invite files), browse community directories, add servers, follow public Nostr hashtags (read-only).
* **Search:** everything on your device, instantly and offline. Server search is optional and private.
* **Communities:** read, post, comment and vote; text, links, images, GIFs and MP4 video. Each community has an **Invite people** button (link plus QR code).
* **Recovery:** make a recovery kit, or split your identity into pieces for friends or other devices.
* **Settings:** text-only mode, delayed sending, server search, themes, and more.

Prefer a native window? Run `agora-desktop` ([DESKTOP](docs/DESKTOP.md)). It has the same features and the same privacy.

![Feed](docs/img/feed.png)

How the browser page stays private:

* It only works on your computer. It needs the one-time link, and other websites can't talk to it.
* It runs no JavaScript.
* Your browser never connects anywhere else. Images and videos are fetched through Tor by Agora itself.
* Links in posts are shown as text, never opened automatically.

Press **Ctrl-C** in the terminal to stop it. There is **no "forgot password"** for the passphrase: it encrypts everything Agora stores on this device, a single file called `agora.store`. Your *identity* can still be recovered with a recovery kit (see below).

<img src="docs/img/post-mobile.png" alt="A post on a narrow screen" width="300">

### 4. Make a recovery kit

**Recovery** → **Make a recovery kit**. Write the short **code** on paper and save the **kit** (a file, a printout, or a photo of its QR code) somewhere else. With both, you can restore your identity on a new device: on the welcome page, open "Restore my identity". Or choose **Split into pieces**: any 3 of 5 pieces given to friends or your other devices bring it back, and fewer reveal nothing.

### 5. Or use the terminal

Every feature also works as a command. Set up with `agora init`, then open an invite, or join with an **id** and a **server address**:

```sh
agora open "agora://invite/…"                         # or: agora open --file invite.json
agora community join --relay ws://exampleonionaddress.onion <community-id>
agora sync
agora feed <community-id>            # what's hot right now
```

Other sorts: `--sort new`, `--sort top`, `--sort best`, `--sort rising`.

```sh
agora show <post-id>                                 # read a post and its comments
agora post <community-id> --title "Hello!" --body "My first post"
agora post <community-id> --title "My cat" --image cat.jpg
agora comment <post-id> "Great point"
agora vote <post-id> up                              # or: down, clear
agora save <post-id>                                 # private, only on your device
agora saved
```

Shortened ids work wherever they're unambiguous, so you don't have to type the full 64 characters.

---

## Everyday tasks

| I want to… | Command |
|---|---|
| see my communities | `agora community list` |
| start my own community | `agora community create --name cooking --relay ws://<server>.onion --media http://<server>.onion` |
| make a separate persona | `agora persona new hobbies`, then add `-p 1` to any command |
| share a post into another community | `agora repost <post-id> --to <other-community-id>` |
| delete something I posted | `agora delete <id>` |
| report spam or abuse | `agora report <id> spam "why"` |
| appeal a removal | `agora appeal <community-id> <mod-action-id> "why it should be restored"` |
| see what moderators did | `agora mod log <community-id>` |
| save mobile data | `agora settings data-saver on` (images aren't downloaded automatically; smaller cache) |
| hide when I'm actually active | Settings → Delayed sending, or `agora settings send-delay 90` (each action is sent after a random delay) |
| post a video without its sound | tick "Remove sound from videos", or `agora post … --strip-audio` |
| change the look | Settings → Theme (light, dark, high contrast, sepia) and accent colour |
| re-rank my feed with a plugin | Settings → Ranking plugins → upload a `.wasm` file (sandboxed: no network, files or keys) |
| hide or boost things in my feed | write rules in a text file (e.g. `hide if title contains "spoiler"`), then `agora settings rules myrules.txt` |
| check whether the servers are reachable | `agora community health <community-id>` |
| invite people | **Invite people** on the community page, or `agora invite <community-id>` (add `--file invite.json` for a file that includes recent posts) |
| open an invite or link | Discover → paste it, or `agora open <link>` |
| find communities | Discover (directories, suggestions), Search, or `agora discover` / `agora search "words" [--remote]` |
| follow a community directory | Discover → Follow a directory, or `agora directory follow <author-key> <name>` |
| publish my own directory | Discover → Publish your own directory, or `agora directory publish <name> <community-id>…` |
| use shared spam/abuse filter lists | Filter lists (`/lists`), or `agora list follow <author-key> <name> [--hide]` |
| publish a filter list | Filter lists → Publish, or `agora list publish <name> entries.txt` (lines like `key <hex> spam bot accounts`) |
| mute someone (privately) | **mute author** on a post, or `agora mute <key>` |
| use a separate identity in one community | community page → **Use a separate identity here** (or **burner**), or `agora persona bind <community> --index N` |
| make a throwaway persona | Settings → Burner, or `agora persona new name --burner` (never in backups) |
| back up my identity | Recovery, or `agora recovery kit kit.txt` / `agora recovery shards -k 3 -n 5` |
| restore my identity | welcome page → Restore, or `agora recovery restore-kit kit.txt` / `agora recovery restore-shards piece1 piece2 …` |
| text only (no images or video at all) | Settings → Text-only mode, or `agora settings text-only on` |
| search servers too | Settings → Allow searching servers, or `agora settings remote-search on` (off by default) |
| read public Nostr hashtags | Discover → Public Nostr feeds, or `agora nostr add --relay wss://… tag` (read-only, text only) |
| add a discovery server | Discover → Discovery servers, or `agora discovery-relay ws://….onion` |
| erase everything right now | `agora panic-wipe` |

Run `agora --help` or `agora <command> --help` at any time.

---

## Staying safe

* **Use different personas for different parts of your life.** The app waits a little before switching personas so the timing doesn't link them. For high-risk personas, use a separate device.
* **Turn on delayed sending if your activity times matter.** Each post, comment and vote then goes out after a random delay of up to a few minutes, so nobody can tell exactly when you were online.
* **Videos keep their picture and sound.** Hidden data is removed, but what the video shows, and any voice in it, can still identify you. Use "Remove sound from videos" when the audio isn't needed.
* **Your writing style can give you away.** Agora hides your network address and metadata, not the way you write.
* **Don't post photos you've shared elsewhere.** Metadata is stripped, but a picture someone has already seen can still be recognized.
* **Links are never opened automatically,** and tracking parameters are removed. Look at the domain before you open one: lookalike domains are shown in `xn--` form.
* **Long post?** Use `--body -` and paste or pipe the text, so it doesn't end up in your shell history.
* **Make a recovery kit, and keep the code apart from the kit.** Anyone holding both (or enough recovery pieces) *is* you.
* **Use a burner for anything you never want linked to you.** Burners are never in recovery kits, so a stolen backup can't reveal them; lose the device and they are gone.
* **Server search is off by default.** When you turn it on, servers see the words you search for (never who you are). Search on your device covers everything you've already synced.
* Use full-disk encryption on your device. `panic-wipe` does its best, but SSDs can keep old copies of data.

## Common questions

**What if a server goes down or gets censored?**
Nothing visible happens. Each community lists several servers, and the app reads from and writes to all of them. When a lost server comes back empty, your app fills it back in.

**Who decides what gets removed?**
Each community's moderators, listed in its signed "charter". Their actions are public (`agora mod log`). Removing a moderator takes agreement from the others. If every moderator turns bad, you can ignore them on your own device (`agora community fork-view`), or the members can re-found the community. The posts belong to nobody's server.

**Can server operators see what I do?**
They see posts that are sent to them, since posts are public. They never see your IP address, your other personas, your saved posts, or what you read.

**Why does posting sometimes take a few seconds?**
Your device does a small "proof of work" for each post. It's almost free for one person and very expensive for a spammer posting thousands of times. New identities do a bit more work for their first day.

**Is there an app for my phone?**
Not yet. On a computer you can use the browser page (`agora ui`, which also adapts to narrow screens) or the native desktop app. A C library (`agora-ffi`) already exposes the whole client for Android and iOS apps; see [MOBILE](docs/MOBILE.md).

**What if I lose my device?**
With a recovery kit and its code (or enough recovery pieces), open Agora on a new device, choose **Restore my identity**, and you're back: same identity, same communities, same filter lists. Without one, the identity can't be recovered. Nobody holds a copy, which is the point.

**How do I find communities if there's no central list?**
Through invites from people you know, directories that anyone can publish and you choose to follow, links in posts, search, and suggestions computed on your device from what you already read. Nothing about what you browse is sent to a server.

**Is the browser page safe to use in my normal browser?**
Yes. The page tells your browser to load nothing except itself: no scripts, no outside images, no fonts, no trackers. Everything that goes on the network is done by Agora over Tor. Links in posts are only shown as text. Paste them into Tor Browser if you want to visit them.

---

## For server operators

Running a node helps keep communities alive. One command sets up a relay, media mirror, hash-list screening and a Tor onion service, with storage and bandwidth caps and a health check:

```sh
agora-relay node up --dir ~/agora-node
```

It prints your node's `.onion` addresses; a community's moderators add them to the charter, and the next sync copies the community over. See **[docs/OPERATING.md](docs/OPERATING.md)** (and `deploy/agora-node.service` for systemd).

### A cheap seed node with a public demo

The fastest way to get people to try a community is a small, text-only node that also serves the read-only web viewer, so a link you share opens in any browser:

```sh
agora-relay node init --text-only --dir ~/seed     # media off; 1 GiB of storage, 256 KiB/s, 256 connections
agora-relay node up --dir ~/seed --demo            # --demo: seed a sample community on first run
```

1. `node up` prints the onion address, the viewer address (`http://….onion/v/`, and `http://127.0.0.1:7777/v/` locally), and with `--demo` a **starter invite** (`agora://c/…`) and a permalink to a deep reply. They're saved in `~/seed/demo.json`.
2. To serve the viewer on the regular web too, put a TLS reverse proxy in front of the `/v/` path, or run `agora-relay viewer --relay ws://… --listen 127.0.0.1:8080` anywhere (it reads from any relays, keeps nothing on disk, and checks every signature).
3. Share a reply's permalink (`/v/r/<id>`) or a community page (`/v/c/<id>`). People read without an account. The page's **Open in Agora** box gives them the invite for the app, where they join over Tor.
4. Text-only mode refuses every media upload (`403`) and serves no media. Raise the caps in `relay.toml` if your node grows.

For your own community instead of the demo: create it in the app, add your node's onion address to the charter, and share the viewer link and the invite (Communities → **Invite people**).

## For developers and security reviewers

* **[Protocol](docs/PROTOCOL.md):** Nostr events, kinds, governance, sync and repair
* **[Threat model](docs/THREAT_MODEL.md):** what Agora defends against, what it doesn't, and residual risks
* **[Security audit](docs/SECURITY_AUDIT.md):** fuzzing, leak audits, red-team results
* **[Releases](docs/RELEASES.md):** signed binaries and how to verify them
* **[Performance](docs/PERFORMANCE.md):** measured under phone-class CPU and memory limits, plus the ARM64 cross-build
* **[Desktop](docs/DESKTOP.md)** and **[Mobile / C ABI](docs/MOBILE.md):** building the native app and embedding the client
* **[AGENTS.md](AGENTS.md):** the contributor guide: invariants, repository map, how to make common changes, and the checks every change must pass

| crate | role |
|---|---|
| `agora-proto` | Nostr event model, Schnorr signatures, NIP-13 PoW, filters, community data model |
| `agora-core` | governance, trust model, ranking, feed rules, WASM plugins |
| `agora-media` | metadata stripping, pHash, sandboxed worker (seccomp + Landlock) |
| `agora-relay` | relay + Blossom media server with policy and operator admin; `node`, `viewer`, `demo` |
| `agora-viewer` | read-only public web viewer: permalinks, threads, mod logs, no JavaScript, signatures checked |
| `agora-net` | swappable transport: built-in Tor (Arti), Tor SOCKS5, loopback dev transport |
| `agora-client` | encrypted store, personas, relay pool with failover and repair |
| `agora-cli` | the `agora` command and the local browser UI (`agora ui`) |
| `agora-ffi` | C ABI (JSON in/out) for embedding the client in Android, iOS or other languages |
| `agora-desktop` | native GPUI desktop app (built separately: `cd crates/agora-desktop && cargo build --release`) |
| `agora-release` | Ed25519 release signing |
| `agora-sim` | red-team simulator |
| `agora-e2e` | end-to-end, Tor, and network-leak tests |

```sh
cargo test --workspace                                        # all tests, including failover and leak audit
cargo clippy --workspace --all-targets -- -D warnings          # must be clean
# the real-Tor onion-service E2E runs as part of the suite whenever `tor` is installed (AGORA_SKIP_TOR=1 skips it)
scripts/lowend-bench.sh                                       # low-end device benchmark (needs systemd user scopes)
cargo run --release -p agora-sim -- 5                         # red-team report
cargo test -p agora-e2e --test journey                        # the cold-start journey: invite → search → post → lose device → recover → self-host → failover
cargo test -p agora-e2e --test viewer                         # web viewer: deep-reply permalink, tampering, failover; text-only node; demo
cargo test -p agora-e2e --test embedded_tor                   # built-in Tor end to end, with no tor daemon (needs the Tor network)
(cd crates/agora-desktop && cargo build --release)            # the native desktop app
```

**Try it locally without Tor** (development only; `--dev-loopback` refuses anything except this machine):

```sh
agora-relay serve --listen 127.0.0.1:7777 --data-dir /tmp/relay1 &
AGORA_STORE=/tmp/dev.store agora --dev-loopback init
AGORA_STORE=/tmp/dev.store agora --dev-loopback community create --name test --relay ws://127.0.0.1:7777 --media http://127.0.0.1:7777
```

## License

MIT
