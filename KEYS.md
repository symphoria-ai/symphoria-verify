# Symphoria ledger signing keys

Symphoria signs its ledger events, exports and published-case manifests with Ed25519. The fingerprint is the
sha256 of the 32 raw public-key bytes (base64-decode the key, then sha256).

| key_id | public key (base64) | sha256 fingerprint | valid |
|---|---|---|---|
| ed25519-be46d89e6126bcc5 | `Y2i5ceAblGgAd9KSWlYUk9VsutXYh1suq4o3Q+VsljE=` | `8b8e528411620aaa0e372b5e4e2c521ac9a681aa994807451f59f10fce54f425` | from 2026-11-28, current |
| ed25519-ba120709c63fa9df | `BKvl11vIYmq1IQlSo3AIEumFXwE6Bbv5r9Uck0fwDbM=` | `2260922040393a86a4f4b838a6e52f23995ff730cb5de778397fc00d610d96aa` | 2026-04-24 to 2026-11-28, retired |

The same fingerprints are published in three places Symphoria's API server does not control. Check that they
agree with each other and with what the API serves:

```sh
dig +short TXT symphoria.ai | grep symphoria-ledger-key          # DNS (Cloudflare)
curl -s https://api.symphoria.ai/api/ledger/public-key | jq -r .public_key | base64 -d | sha256sum
curl -s https://api.symphoria.ai/api/ledger/public-keys/history | jq -r '.keys[].public_key_b64'
```

plus this file (its git history shows when a key was added) and the public gist linked from the README.

What this does and does not give you. A break-in on the API server alone can no longer swap the key without
the swap showing against DNS, this repository and the gist. Someone who controls Symphoria's DNS, GitHub and
API together could still change all of them; keep your own copy of the fingerprint from the day you first
checked it. A key rotation is announced by a new row here, a new TXT record and a gist revision.
