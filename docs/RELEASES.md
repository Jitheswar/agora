# Releases

Binaries are signed with Ed25519. One signature covers `SHA256SUMS`, which lists every artifact.

## Verify

```sh
agora-release verify dist/ <release-pubkey-hex>
# OK: signature valid, 4 artifacts verified
```

Verification fails if:

* the signature is wrong or was made by another key;
* any artifact differs from its listed hash;
* a file appears that isn't listed.

Build `agora-release` from source (`cargo build -p agora-release`) to bootstrap trust. Release public key: *published by the maintainer with the first tagged release.*

## Produce

```sh
agora-release keygen ~/.agora-release.key    # once; prints the public key; never overwrites an existing key
scripts/release.sh ~/.agora-release.key      # release build with --locked and path remapping, then sign dist/
```

Keep the signing key offline.
