#!/usr/bin/env python3
"""Check a case Symphoria published, without trusting Symphoria's servers for the result.

Two steps. `fetch` downloads what the check needs once (the signed manifest, the published copy, the
OpenTimestamps proof and the Bitcoin block headers it names, each header from two public explorers that
must agree). `check` then runs offline on that folder.

    python3 verify_case.py fetch hCaKbTi9psicsmdqgODx cases/destinus
    python3 verify_case.py check cases/destinus            # no network needed
    python3 verify_case.py check cases/destinus --online   # also re-reads the block headers live

What a pass shows:
  1. the manifest is signed by a Symphoria ledger key whose fingerprint is pinned in verifier.py
     (SYMPHORIA_LEDGER_KEYS) and published in DNS (TXT symphoria.ai) and in a public gist;
  2. the copy you downloaded is byte for byte the copy that manifest signed (its sha256 is in it);
  3. each anchored hash sits in a Merkle tree whose root an OpenTimestamps proof commits to a Bitcoin
     block, and that block header carries real proof of work.

What a pass does not show: that the findings are true or complete, or that nothing was left out. Today the
Bitcoin anchor covers the publication's seal event, whose body is not public, so the run says it cannot
tie that anchor to this manifest. When Symphoria serves manifest_anchor (the manifest's own sha256 as a
Merkle leaf), the check uses it and the tie is proven.

Exit codes: 0 every check passed; 1 a check failed; 2 a file is missing or malformed; 3 the Bitcoin proof is
still pending; 4 the signing key is not one this file trusts; 5 the copy is not the sealed one but a changed
copy Symphoria signed a statement for (the change itself cannot be checked from outside).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from verifier import (  # noqa: E402
    ESPLORA_DEFAULT,
    SYMPHORIA_LEDGER_KEYS,
    _HeaderShim,
    _rfc6962_leaf_hash,
    _rfc6962_root,
    check_header_work,
    fetch_agreed_header,
    key_fingerprint,
)

API = "https://api.symphoria.ai"
SERVED_FORMAT = "symphoria.published-copy.served/1"


def canonical(doc: dict) -> bytes:
    body = {k: v for k, v in doc.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def ed25519_ok(message: bytes, signature_b64: str, public_key_b64: str) -> bool:
    from nacl.exceptions import BadSignatureError
    from nacl.signing import VerifyKey
    try:
        VerifyKey(base64.b64decode(public_key_b64)).verify(message, base64.b64decode(signature_b64))
        return True
    except (BadSignatureError, ValueError, TypeError):
        return False


def get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "symphoria-verify-case/1"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def anchors(ledger: dict) -> list:
    out = []
    if isinstance(ledger.get("manifest_anchor"), dict):
        out.append(("manifest", ledger["manifest_anchor"]))
    if isinstance(ledger.get("anchor"), dict):
        out.append(("seal", ledger["anchor"]))
    return out


def ots_attestations(ots_bytes: bytes):
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
    from opentimestamps.core.serialize import BytesDeserializationContext
    from opentimestamps.core.timestamp import DetachedTimestampFile
    d = DetachedTimestampFile.deserialize(BytesDeserializationContext(ots_bytes))
    atts = [(msg, a) for msg, a in d.timestamp.all_attestations() if isinstance(a, BitcoinBlockHeaderAttestation)]
    return d.file_digest.hex(), atts


def fetch(case_id: str, out: Path, esplora: list) -> int:
    out.mkdir(parents=True, exist_ok=True)
    ledger_raw = get(f"{API}/api/published-cases/{case_id}/ledger")
    ledger = json.loads(ledger_raw)
    (out / "ledger.json").write_bytes(ledger_raw)
    (out / "copy.json").write_bytes(get(API + ledger["copy_url"]))
    headers = {}
    for name, a in anchors(ledger):
        if not a.get("proof_url"):
            print(f"  {name} anchor: {a.get('status')}, no Bitcoin proof yet")
            continue
        ots = get(API + a["proof_url"])
        (out / f"{name}.ots").write_bytes(ots)
        _digest, atts = ots_attestations(ots)
        for _msg, att in atts:
            if att.height not in headers:
                header, block_hash = fetch_agreed_header(att.height, esplora)
                headers[att.height] = {"hash": block_hash, "header": header.raw.hex(), "explorers": esplora}
    (out / "headers.json").write_text(json.dumps(headers, indent=1, sort_keys=True))
    print(f"fetched case {case_id} into {out} ({len(headers)} block header(s), each from {len(esplora)} explorers)")
    return 0


class Run:
    def __init__(self) -> None:
        self.worst = 0

    def ok(self, msg: str) -> None:
        print(f"  PASS  {msg}")

    def note(self, msg: str) -> None:
        print(f"  NOTE  {msg}")

    def bad(self, msg: str, code: int = 1) -> None:
        print(f"  FAIL  {msg}")
        self.raise_to(code)

    def raise_to(self, code: int) -> None:
        rank = {0: 0, 3: 1, 5: 2, 4: 3, 1: 4}
        if rank[code] > rank[self.worst]:
            self.worst = code


def check(folder: Path, extra_keys: list, online: bool, esplora: list) -> int:
    try:
        ledger = json.loads((folder / "ledger.json").read_text())
        copy = (folder / "copy.json").read_bytes()
        headers = json.loads((folder / "headers.json").read_text()) if (folder / "headers.json").exists() else {}
        manifest = ledger["manifest"]
    except (OSError, ValueError, KeyError) as e:
        print(f"cannot read {folder}: {e}")
        return 2
    run = Run()
    print(f"Symphoria published case {ledger.get('case_id')}, version {ledger.get('snapshot_id')}")

    key = manifest.get("public_key_b64") or ""
    fp = key_fingerprint(key) or "?"
    trusted = {key_fingerprint(k) for k in SYMPHORIA_LEDGER_KEYS} | {k.lower() for k in extra_keys}
    trusted |= {key_fingerprint(k) for k in extra_keys if key_fingerprint(k)}
    print(f"  key sha256 {fp}")
    print("        compare: dig +short TXT symphoria.ai | grep symphoria-ledger-key")
    if fp in trusted:
        run.ok("the signing key is a pinned Symphoria ledger key")
    else:
        run.bad("the signing key is not pinned in verifier.py and was not passed with --key", 4)

    msha = hashlib.sha256(canonical(manifest)).hexdigest()
    if ledger.get("manifest_sha256") and ledger["manifest_sha256"] != msha:
        run.bad(f"manifest sha256 {msha} differs from the ledger's {ledger['manifest_sha256']}")
    else:
        run.ok(f"manifest sha256 {msha}")
    if manifest.get("signature") and ed25519_ok(canonical(manifest), manifest["signature"], key):
        run.ok("Ed25519 signature over the manifest is valid")
    else:
        run.bad("the manifest signature does not verify")

    csha = hashlib.sha256(copy).hexdigest()
    if csha == manifest.get("payload_sha256"):
        run.ok(f"copy.json sha256 {csha} is the payload_sha256 the manifest signed")
    else:
        st = ((ledger.get("served_copy") or {}).get("statement")) or {}
        if (st.get("format") == SERVED_FORMAT and st.get("served_sha256") == csha
                and st.get("sealed_payload_sha256") == manifest.get("payload_sha256")
                and key_fingerprint(st.get("public_key_b64") or "") in trusted
                and st.get("signature") and ed25519_ok(canonical(st), st["signature"], st["public_key_b64"])):
            run.bad(f"copy.json ({csha[:16]}…) is not the sealed copy; Symphoria signed that it is the sealed one "
                    f"with these changes: {', '.join(st.get('changes') or [])}. The change cannot be checked from "
                    f"outside", 5)
        else:
            run.bad(f"copy.json sha256 {csha} is not the signed payload_sha256 {manifest.get('payload_sha256')}")

    for name, a in anchors(ledger):
        leaf = a.get("content_hash") or ""
        if a.get("status") != "anchored":
            run.note(f"{name} anchor is {a.get('status')}: not in a Bitcoin block yet")
            run.raise_to(3)
            continue
        p = a.get("proof") or {}
        root = _rfc6962_root(p.get("leaf_hash") or _rfc6962_leaf_hash(leaf).hex(), p.get("siblings") or [],
                             p.get("leaf_index", -1), p.get("tree_size", 0))
        if p.get("leaf_hash") and p["leaf_hash"] != _rfc6962_leaf_hash(leaf).hex():
            run.bad(f"{name}: the Merkle leaf is not the hash {leaf[:16]}…")
            continue
        if root is None or root != a.get("merkle_root"):
            run.bad(f"{name}: the Merkle path does not reach root {a.get('merkle_root')}")
            continue
        run.ok(f"{name} hash {leaf[:16]}… is leaf {p.get('leaf_index')} of {p.get('tree_size')} under root {root[:16]}…")
        if name == "manifest" and leaf != msha:
            run.bad("the manifest anchor is for another hash than this manifest")
        if name == "seal":
            run.note("the seal hash is the publication.sealed event; its body is not public, so this run cannot "
                     "show that the event covers this manifest" if "manifest" not in dict(anchors(ledger))
                     else "the seal anchor is checked too; the manifest anchor above ties Bitcoin to this manifest")
        ots_path = folder / f"{name}.ots"
        if not ots_path.exists():
            run.bad(f"{name}: {ots_path.name} missing, run fetch")
            continue
        digest, atts = ots_attestations(ots_path.read_bytes())
        if digest != root:
            run.bad(f"{name}: the .ots proof stamps {digest[:16]}…, not the root")
            continue
        if not atts:
            run.note(f"{name}: the .ots proof has calendar attestations only (pending)")
            run.raise_to(3)
            continue
        seen = set()
        for msg, att in atts:
            if att.height in seen:
                continue
            seen.add(att.height)
            try:
                if online:
                    header, bh = fetch_agreed_header(att.height, esplora)
                    how = f"{len(esplora)} explorers agree now"
                else:
                    saved = headers[str(att.height)]
                    raw = bytes.fromhex(saved["header"])
                    check_header_work(raw, saved["hash"])
                    header, bh = _HeaderShim(raw), saved["hash"]
                    how = "header saved at fetch, proof of work checked offline"
                att.verify_against_blockheader(msg, header)
                import datetime
                when = datetime.datetime.fromtimestamp(header.nTime, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                run.ok(f"{name}: Bitcoin block {att.height} ({bh[:16]}…, {when}) commits to the root ({how})")
            except Exception as e:
                run.bad(f"{name}: Bitcoin block {att.height}: {type(e).__name__}: {e}")
    print("RESULT", {0: "PASS", 1: "FAIL", 3: "PENDING", 4: "KEY NOT TRUSTED", 5: "CHANGED COPY"}.get(run.worst, run.worst),
          f"(exit {run.worst}). A pass shows the copy is the one the key signed, and that each anchored hash existed by its block time; "
          f"not that the findings are true or complete.")
    return run.worst


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch", help="download a published case once (needs network)")
    f.add_argument("case_id")
    f.add_argument("folder", nargs="?")
    c = sub.add_parser("check", help="check a fetched case (offline unless --online)")
    c.add_argument("folder")
    c.add_argument("--key", action="append", default=[], help="also trust this key (base64 or sha256 hex)")
    c.add_argument("--online", action="store_true", help="re-read block headers from the explorers now")
    for p in (f, c):
        p.add_argument("--esplora", action="append", help="Esplora API base URL, repeatable (default: two public)")
    a = ap.parse_args()
    esplora = a.esplora or ESPLORA_DEFAULT
    if a.cmd == "fetch":
        return fetch(a.case_id, Path(a.folder or f"cases/{a.case_id}"), esplora)
    return check(Path(a.folder), a.key, a.online, esplora)


if __name__ == "__main__":
    sys.exit(main())
