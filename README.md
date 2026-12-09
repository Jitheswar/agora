# Agora

**Online communities where nobody — not even the people running the servers — knows who you are.**

Agora is like Reddit: you join communities, post text, links, images, GIFs and videos, comment, upvote and downvote, and save posts for later. The difference is what's underneath:

* 🕶️ **You're anonymous.** No email, no phone number, no account sign-up. Your identity is a key that lives only on your device, and every connection goes through [Tor](https://www.torproject.org/), so servers never see your IP address.
* 🎭 **You can have several personas** (say, "work" and "hobbies") that no one can link to each other.
* 🧹 **Your photos don't give you away.** Location, camera model and other hidden data are removed from images and videos before they leave your device.
* 🛡️ **Nobody can switch it off.** Each community lives on several independent servers. If one is shut down, seized or censored, the app quietly switches to another, then restores the missing posts.
* ⚖️ **Moderation is fair and visible.** Every moderator action is public and signed. You can appeal. One pressured moderator can't take over a community, because other moderators can overrule them.
* 🤖 **Bots don't win.** Ranking happens on *your* device. It gives more weight to established, trusted members and treats a swarm of coordinated bots as a single voice. Our attack simulations show spam floods, vote brigades and fake report campaigns all fail.

> **Status:** early software (v0.1.1). You use Agora in your web browser through a private page that runs on your own computer (`agora ui`), or from the terminal. Linux x86-64 binaries are signed and published; it also builds for ARM64 Linux, but hasn't been tested on phones yet, and there's no phone app.

---

## Get started in 5 minutes

### 1. Install Tor

Agora sends everything through Tor, so you need Tor running in the background:

* **Linux:** `sudo apt install tor` (Debian/Ubuntu) or `sudo pacman -S tor` (Arch), then `sudo systemctl start tor`
* **macOS:** `brew install tor && brew services start tor`
* **Or** just keep the [Tor Browser](https://www.torproject.org/download/) open, and add `--tor 127.0.0.1:9150` to every `agora` command.

### 2. Get Agora

Download the [latest release](https://github.com/Jitheswar/agora/releases/latest) and check its signature (see [RELEASES](docs/RELEASES.md)), or build it yourself with [Rust](https://rustup.rs):

```sh
git clone https://github.com/Jitheswar/agora && cd agora
cargo build --release
sudo cp target/release/agora target/release/agora-media-worker /usr/local/bin/
```

`agora-media-worker` is the sandboxed helper that cleans images and videos; keep it next to `agora`.

### 3. Create your identity

```sh
agora init
```

Choose a strong passphrase. It encrypts everything Agora stores on your device, which is a single file called `agora.store`. **There is no "forgot password".** Nobody, including us, can recover it.

### 4. Open the app

```sh
agora ui
```

This prints a link like `http://127.0.0.1:41234/login?t=…`. Open it in your browser. From there you can:

* **Join a community:** paste the community id and server address someone shared with you.
* **Start your own community:** you become its first moderator.
* **Read, post, comment and vote.** You can post text, links, images, GIFs and MP4 video.
* **Switch personas** from the menu at the top.
* **Save posts** privately, **report** spam, read the public **mod log**, and **appeal** removals.

![Feed](docs/img/feed.png)

How the page stays private:

* It only works on your computer. It needs the one-time link, and other websites can't talk to it.
* It runs no JavaScript.
* Your browser never connects anywhere else. Images and videos are fetched through Tor by Agora itself.
* Links in posts are shown as text, never opened automatically.

Press **Ctrl-C** in the terminal to stop it.

<img src="docs/img/post-mobile.png" alt="A post on a narrow screen" width="300">

### 5. Or use the terminal

Every feature also works as a command. Someone shares a community with you as an **id** and a **server address**:

```sh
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
Not yet. Today you run `agora ui` on a computer and use it in your browser; the page also adapts to narrow screens. The client library (`agora-client`) is built so a native mobile app can be added on top of it.

**Is the browser page safe to use in my normal browser?**
Yes. The page tells your browser to load nothing except itself: no scripts, no outside images, no fonts, no trackers. Everything that goes on the network is done by Agora over Tor. Links in posts are only shown as text. Paste them into Tor Browser if you want to visit them.

---

## For server operators

Running a relay helps keep communities alive. One binary serves posts and media, runs as a Tor onion service, and comes with rate limits, spam defenses and illegal-content hash screening. See **[docs/OPERATING.md](docs/OPERATING.md)**.

## For developers and security reviewers

* **[Protocol](docs/PROTOCOL.md):** Nostr events, kinds, governance, sync and repair
* **[Threat model](docs/THREAT_MODEL.md):** what Agora defends against, what it doesn't, and residual risks
* **[Security audit](docs/SECURITY_AUDIT.md):** fuzzing, leak audits, red-team results
* **[Releases](docs/RELEASES.md):** signed binaries and how to verify them
* **[Performance](docs/PERFORMANCE.md):** measured under phone-class CPU and memory limits, plus the ARM64 cross-build
* **[AGENTS.md](AGENTS.md):** the contributor guide: invariants, repository map, how to make common changes, and the checks every change must pass

| crate | role |
|---|---|
| `agora-proto` | Nostr event model, Schnorr signatures, NIP-13 PoW, filters, community data model |
| `agora-core` | governance, trust model, ranking, feed rules, WASM plugins |
| `agora-media` | metadata stripping, pHash, sandboxed worker (seccomp + Landlock) |
| `agora-relay` | relay + Blossom media server with policy and operator admin |
| `agora-net` | swappable transport: Tor SOCKS5, loopback dev transport |
| `agora-client` | encrypted store, personas, relay pool with failover and repair |
| `agora-cli` | the `agora` command and the local browser UI (`agora ui`) |
| `agora-release` | Ed25519 release signing |
| `agora-sim` | red-team simulator |
| `agora-e2e` | end-to-end, Tor, and network-leak tests |

```sh
cargo test --workspace                                        # all tests, including failover and leak audit
cargo clippy --workspace --all-targets -- -D warnings          # must be clean
# the real-Tor onion-service E2E runs as part of the suite whenever `tor` is installed (AGORA_SKIP_TOR=1 skips it)
scripts/lowend-bench.sh                                       # low-end device benchmark (needs systemd user scopes)
cargo run --release -p agora-sim -- 5                         # red-team report
```

**Try it locally without Tor** (development only; `--dev-loopback` refuses anything except this machine):

```sh
agora-relay serve --listen 127.0.0.1:7777 --data-dir /tmp/relay1 &
AGORA_STORE=/tmp/dev.store agora --dev-loopback init
AGORA_STORE=/tmp/dev.store agora --dev-loopback community create --name test --relay ws://127.0.0.1:7777 --media http://127.0.0.1:7777
```

## License

MIT
