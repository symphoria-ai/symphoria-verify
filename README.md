# symphoria-verify

Check Symphoria's evidence yourself, with code you can read in one sitting. MIT licensed.

Two verifiers, both Python 3, both run offline once their inputs are downloaded:

- `verify_case.py` checks a case published on Symphoria (https://api.symphoria.ai/api/published-cases).
- `verifier.py` checks an investigation export ZIP. It is the same file that ships inside every export.

They need two libraries, pinned in `requirements.txt`: PyNaCl (Ed25519) and opentimestamps (the
OpenTimestamps reference code).

```sh
git clone https://github.com/symphoria-ai/symphoria-verify && cd symphoria-verify
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt

.venv/bin/python verify_case.py fetch hCaKbTi9psicsmdqgODx cases/destinus   # the one step that uses the network
.venv/bin/python verify_case.py check cases/destinus                       # offline
```

## What `verify_case.py check` proves

1. The manifest is signed by a Symphoria ledger key whose fingerprint is pinned here (see `KEYS.md`) and in
   DNS (`dig +short TXT symphoria.ai`).
2. `copy.json` is byte for byte the copy that manifest signed: its sha256 is the manifest's `payload_sha256`.
3. Each anchored hash is a leaf of an RFC 6962 Merkle tree whose root an OpenTimestamps proof commits to a
   Bitcoin block, and that block header (fetched from mempool.space and blockstream.info, which must agree)
   carries real proof of work. `--online` re-reads the headers at check time; `--esplora <url>` uses your own
   node's Esplora API.

## What it does not prove

- That the findings are true or complete, or that nothing was left out of the case. Signing and timestamping
  show that bytes are unchanged since a time, nothing more.
- Today the Bitcoin anchor of a published case covers its `publication.sealed` event, whose body is not public,
  so the run says it cannot tie that anchor to the manifest. Once the API serves `manifest_anchor` (the
  manifest's own sha256 as a Merkle leaf), the same command checks that tie.
- If Symphoria changed the public copy after sealing (an admin masked contact data, or a link the owner kept
  private was left out), `copy.json` is not the sealed copy. The ledger then carries a statement signed with the
  ledger key that names the change, and the run exits 5. The change itself cannot be checked from outside.

## Exit codes

| code | meaning |
|---|---|
| 0 | every check passed |
| 1 | a check failed (tampered copy, bad signature, broken Merkle path, wrong block) |
| 2 | a file is missing or malformed |
| 3 | the Bitcoin proof is still pending |
| 4 | the signing key is not pinned here and was not passed with `--key` |
| 5 | the copy is a changed copy Symphoria signed a statement for, not the sealed one |

## The same checks with stock tools

```sh
B=https://api.symphoria.ai; ID=hCaKbTi9psicsmdqgODx
curl -s $B/api/published-cases/$ID/ledger > ledger.json
jq -jcS '.manifest|del(.signature)' ledger.json > manifest.json; sha256sum manifest.json   # = .manifest_sha256
curl -s $B$(jq -r .copy_url ledger.json) | sha256sum                                    # = .manifest.payload_sha256
jq -r .manifest.public_key_b64 ledger.json | base64 -d | sha256sum                      # = the TXT record
```

`ots verify` from the OpenTimestamps client checks the `.ots` proof at `.anchor.proof_url` against your own
Bitcoin node.

## Keys

See `KEYS.md`. The fingerprint of the current key is
`8b8e528411620aaa0e372b5e4e2c521ac9a681aa994807451f59f10fce54f425`.
