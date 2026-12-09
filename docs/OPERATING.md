# Operating a relay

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
```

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

Queries are limited per connection and have a deadline.

## Backups and seizure

`data_dir` holds a SQLite database and blobs. It contains no user IPs: Tor never reveals them. If a relay is seized or wiped, clients repair a fresh relay automatically on their next sync (see PROTOCOL.md).
