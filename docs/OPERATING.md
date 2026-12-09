# Operating a relay

## One-command community node

The quickest way to host a community: one command sets up and runs the relay, the Blossom media
mirror, the hash-list screening hook and a Tor onion service with DoS defences, storage caps and
a health endpoint.

```sh
agora-relay node up --dir ~/agora-node --name "my community node" \
    --max-db-mb 4096 --max-media-mb 16384 --bandwidth-kib 512
```

On first run it creates `~/agora-node/` (mode 0700) with:

* `relay.toml`: the relay config, with a `[node]` section for the bandwidth cap. Edit it and restart; `node up` never overwrites it.
* `hashlists/`: drop `*.sha256` and `*.phash` files from your hash-list provider here. They're imported at start and every 10 minutes.
* `tor/`: a private Tor instance, its torrc (regenerated on every start), and the onion service keys. Back up `tor/hs/` to keep your `.onion` address.
* `node.json`: the relay and media addresses to give to communities.

It prints the node's `ws://....onion` (relay) and `http://....onion` (media) addresses. Add them to a
community: a moderator runs `agora charter propose <community> --relay <existing> --relay ws://<new>.onion`,
and the next sync copies the community's history onto your node.

* The relay listens on 127.0.0.1 only and is reachable only through the onion address.
* Tor runs as a child process tied to the node (`__OwningControllerProcess`), so it stops when the node stops.
* The onion service has PoW defences, intro-point rate limits and stream caps. `--bandwidth-kib` sets `BandwidthRate` (burst = 2×).
* `--no-tor` runs a local test node with no onion service (this machine only).

```sh
agora-relay node status --dir ~/agora-node     # events, blobs, sizes vs. caps, hash-list entries, Tor bootstrap
curl -s http://127.0.0.1:7777/health           # {"status":"ok","events":...,"db_bytes":...,"storage_full":false,...}
```

### Text-only seed node

```sh
agora-relay node init --text-only --dir ~/seed   # then: agora-relay node up --dir ~/seed [--demo]
```

A seed node is the cheapest useful node: text only, with the web viewer on. Compared with the
defaults, `relay.toml` gets:

* `[media] enabled = false`: `PUT /upload` is refused with `403` ("this server is text-only") before any byte is parsed, and `/<sha256>` returns `404`. The media worker is never started.
* Tighter limits: `max_db_mb = 1024`, Tor `bandwidth_kib = 256`, `max_connections = 256`, `global_events_per_sec = 50`.
* `[viewer] enabled = true` with `renders_per_sec = 5`.

When the database is full, only governance events are accepted, so communities can still migrate.

`--demo` (on `node up`) seeds a sample community on first run: two moderators, a welcome post, a
60-comment discussion with a 10-level reply chain, votes, and a mod log with a removal, an appeal
and reinstatement, a spam removal and a ban. It prints, and saves to `demo.json`, the community
id, a **starter invite** (`agora://c/<id>?r=ws://<onion>`) and a deep-reply permalink. Share the
viewer link for people to read and the invite for people to join in the app. The demo is ordinary
signed content; delete it with `admin block-event`, or start without `--demo`.

To try everything on one machine, `agora-relay demo [--dir agora-demo] [--port 7780]` runs two
text-only relays (ports 7780 and 7781) with the demo content and viewers, and prints the links
and the invite. Press Enter to stop or restart relay A and watch the viewer and the app fail over.

### Web viewer

A read-only HTML view of communities: no account, no JavaScript, no cookies, nothing from other
origins, signatures and moderation verified as in the app (THREAT_MODEL, "Public web viewer").

| URL | page |
|---|---|
| `/v/` | communities on this server |
| `/v/c/<community>` (`?sort=hot\|new\|top`) | a community's posts, rules and moderators |
| `/v/c/<community>/modlog` | the public mod log |
| `/v/p/<post>` (`?focus=<comment>`) | a post and its full thread, the focused reply highlighted |
| `/v/r/<comment>` | a reply permalink: the reply highlighted, its ancestors, its direct replies, and "View full thread" |
| `/v/e/<id>` | redirects any event id to its page |

Turn it on in `relay.toml` (a node's `relay.toml` already has the section):

```toml
[viewer]
enabled = true
# listen = "0.0.0.0:8080"   # optional extra listener for the viewer only (e.g. behind a TLS proxy)
relays = []                  # other relays to read from (the node's own relay is always first)
# tor_socks = "127.0.0.1:9050"      # how to reach non-local relays (node up sets this to its own Tor)
# onion_url = "http://<x>.onion"    # shown to clearnet readers; node up fills it in
cache_secs = 15
renders_per_sec = 20
allow_indexing = false       # true: let search engines index (X-Robots-Tag otherwise says noindex)
```

On a node, the viewer is served on the relay's port under `/v/` (so on the onion address too), and
a browser opening the node's root is redirected there. Readers on the `.onion` see a "reading over
Tor" banner; everyone else sees "not anonymous" and the onion address. To put it on the regular web,
proxy only `/v/` from a TLS reverse proxy (pass the `Host` header through), or run a viewer anywhere
with no database at all:

```sh
agora-relay viewer --listen 127.0.0.1:8080 --relay ws://<onion-a>.onion --relay ws://<onion-b>.onion \
    --tor 127.0.0.1:9050 --onion-url http://<onion-a>.onion --name "my community, read-only"
```

It fails over between the relays, drops anything with a bad signature, and keeps only a short
in-memory cache.

For a server, `deploy/agora-node.service` is a hardened systemd unit for `node up`
(install the binaries, `useradd --system agora`, then `systemctl enable --now agora-node`).

The sections below configure a relay by hand.

A relay is one binary (`agora-relay`) plus the media worker (`agora-media-worker`, placed next to it). It serves Nostr WebSocket, NIP-11, and Blossom on one port. Bind it to loopback and publish it as a Tor onion service.

## Install

```sh
agora-release verify dist/ <release-pubkey>    # see RELEASES.md
install -m755 dist/agora-relay dist/agora-media-worker /usr/local/bin/
useradd --system --home /var/lib/agora agora
```

## Configure

`/etc/agora/relay.toml`. Every field is optional and the defaults are safe; unknown keys are rejected.

```toml
listen = "127.0.0.1:7777"
data_dir = "/var/lib/agora"
public_url = "http://<your-onion>.onion"
name = "my agora relay"

[limits]
max_connections = 1024
conn_events_per_min = 120
pubkey_events_per_min = 30
new_pubkey_events_per_hour = 20
global_events_per_sec = 500
query_timeout_ms = 2000
max_duplicate_copies = 2

[pow]              # NIP-13 bits
base_bits = 8
new_key_bits = 16  # for new_key_secs after a key is first seen here
new_key_secs = 86400
report_bits = 16
appeal_bits = 16
genesis_bits = 18

[time]
max_future_secs = 300
max_backdate_secs = 172800

[media]
enabled = true
max_upload_bytes = 52428800
uploads_per_hour_per_pubkey = 30
worker_timeout_secs = 30
phash_distance = 6
max_concurrent_jobs = 4
hashlist_dir = "/var/lib/agora/hashlists"   # *.sha256 / *.phash, re-imported every 10 min
screen_command = []                          # e.g. ["/usr/local/bin/my-screen"]; see below
screen_timeout_secs = 20
screen_fail_closed = true

[storage]          # 0 = unlimited
max_db_mb = 8192   # when full, only governance events (charters, moderation, appeals, deletions) are accepted
max_media_mb = 32768
```

**Screening hook.** `screen_command` runs for every upload, after the media has been sanitized. It
gets the blob on stdin and `AGORA_SHA256`, `AGORA_MIME` and `AGORA_PHASH` in a clean environment.
Exit 0 allows the upload and exit 1 rejects it. Any other exit, a crash or a timeout rejects it too,
unless you set `screen_fail_closed = false`. Use it to plug in a provider's matching service or a
local classifier. Rejections are counted in `stats` (`screening_hits`). The uploader only gets a generic "upload rejected by server policy" (HTTP 451), never the reason or the list.

**Health.** `GET /health` returns public numbers only: status, version, uptime, event and blob counts,
database and media size against their caps, `storage_full`, and the number of connections.

## Publish as an onion service

```sh
agora-relay torrc --hs-dir /var/lib/tor/agora --target 127.0.0.1:7777 >> /etc/tor/torrc
systemctl reload tor && cat /var/lib/tor/agora/hostname
```

The snippet turns on Tor's onion-service PoW DoS defense (tor ≥ 0.4.8), introduction-point rate limits, and stream caps. Put the `.onion` address in `public_url`.

## Run

```sh
agora-relay serve --config /etc/agora/relay.toml
```

A suitable systemd unit runs it as the `agora` user with `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/agora`, and `PrivateTmp=yes`. The media worker also applies its own seccomp, Landlock and rlimit sandbox to every job.

## Operator controls

Run these against the data directory while the server is running:

```sh
agora-relay admin --data-dir /var/lib/agora stats
agora-relay admin --data-dir /var/lib/agora ban-pubkey <hex>        # and unban-pubkey
agora-relay admin --data-dir /var/lib/agora block-event <id>        # deletes and blocks re-insertion
agora-relay admin --data-dir /var/lib/agora block-blob <sha256>
agora-relay admin --data-dir /var/lib/agora deny-community <id>     # and allow-community
agora-relay admin --data-dir /var/lib/agora import-hashlist list.txt
```

Hash lists hold one entry per line: either a 64-hex SHA-256 (exact match) or a 16-hex 64-bit pHash (matched within `phash_distance`). Lists stay on the server and are never served to clients.

Operator controls affect only your relay. Communities stay available through their other relays, which is intended: no single operator is a choke point, and no operator is forced to host what they don't want to.

## What the relay enforces

For each event, in order:

1. Size and shape limits, then signature and id verification.
2. Blocked keys, events and communities.
3. Required PoW. The *committed* target counts; new keys, reports, appeals and genesis need more.
4. The time window.
5. Rate limits per connection, per key, per new key, and globally.
6. The duplicate-content throttle.

Queries are limited per connection and have a deadline. NIP-50 `search` filters use the FTS5 index; terms are quoted, so FTS syntax in a query is treated as text.

## Backups and seizure

`data_dir` holds a SQLite database and blobs. It contains no user IPs: Tor never reveals them. If a relay is seized or wiped, clients repair a fresh relay automatically on their next sync (see PROTOCOL.md).
