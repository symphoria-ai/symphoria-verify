#!/usr/bin/env python3
"""Self-contained Symphoria evidence-bundle verifier.

This script ships INSIDE every export ZIP at `verifier.py`. It re-runs
every cryptographic check the live Symphoria service ran when emitting
each event — content hash, Ed25519 signature, prev_hash chain linkage,
RFC 6962 Merkle inclusion, OpenTimestamps → Bitcoin anchor — without
talking to Symphoria's servers at all. Bitcoin block headers come from
two independent public Esplora APIs (mempool.space and blockstream.info)
that must agree, and each header's proof of work is checked here, so no
single website can vouch for a block alone. Users who run their own
Bitcoin node pass `--esplora` (any Esplora-compatible host, repeatable)
or run the canonical `ots verify` CLI against their own bitcoind.

USAGE

    pip install -r requirements.txt     # PyNaCl, opentimestamps
    python verifier.py path/to/bundle/         # extracted ZIP
    python verifier.py path/to/bundle.zip      # zipped, auto-extracted

EXIT CODES

    0  every event verified, including Bitcoin attestation where present,
       and every hash-chained event is signed under a Symphoria ledger key
       this file knows (SYMPHORIA_LEDGER_KEYS, or --key), directly or
       through the chain
    1  one or more events FAILED a check
    2  bundle could not be opened or manifest is malformed
    3  at least one event is in pending state (OTS not yet confirmed)
    4  origin not established: the bundle is internally consistent, but
       some events are unsigned or signed by a key this file does not
       know, so anyone could have made them

TRUST

    The bundle's keys/public-keys.json says which key signed an event; it
    is never what makes a key trusted, since whoever made the bundle wrote
    it. Symphoria's ledger public keys are written into this file below,
    and Symphoria publishes them at
    https://api.symphoria.ai/api/ledger/public-keys/history. A forger can
    edit this file too, so if the bundle did not come to you from Symphoria
    directly, check SYMPHORIA_LEDGER_KEYS against that page or pass the key
    you fetched yourself with --key.

WHY A SINGLE FILE

    A verifier that lives in a separate package can rot or be tampered
    with via supply-chain attacks. One file can be read whole: it's
    deliberately short and import-light so a third party can audit it
    in a sitting. The copy inside a bundle is only as trustworthy as
    whoever handed you the bundle (see TRUST).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import tempfile
import urllib.request
import urllib.error
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# ────────────────────────────────────────────────────────────────────
# Dependencies (lazy: explicit error message if missing)
# ────────────────────────────────────────────────────────────────────

def _require_pynacl():
    try:
        from nacl.signing import VerifyKey  # noqa: F401
        from nacl.exceptions import BadSignatureError  # noqa: F401
    except ImportError:
        sys.exit(
            "✗ Missing dependency. Run:\n"
            "    pip install PyNaCl==1.5.0 opentimestamps==0.4.5\n"
        )


def _require_opentimestamps():
    try:
        from opentimestamps.core.timestamp import DetachedTimestampFile  # noqa: F401
        from opentimestamps.core.notary import BitcoinBlockHeaderAttestation  # noqa: F401
    except ImportError:
        sys.exit(
            "✗ Missing dependency. Run:\n"
            "    pip install opentimestamps==0.4.5\n"
        )


# ────────────────────────────────────────────────────────────────────
# Tree algorithm constants
# ────────────────────────────────────────────────────────────────────

TREE_ALGO_V0 = "symphoria-v0"
TREE_ALGO_RFC6962 = "rfc6962-v1"


# ────────────────────────────────────────────────────────────────────
# 1. Canonical JSON + content_hash recompute
#
# Symphoria-Canonical-JSON v1: sorted keys, no whitespace, UTF-8,
# no NaN/Infinity. Same hash bytes on any machine that follows the
# rule. The hashed material is exactly the fields the backend's
# `_hash_fields()` includes — id, content_hash, signature are
# deliberately excluded.
# ────────────────────────────────────────────────────────────────────

def canonicalize(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def recompute_content_hash(event: Dict[str, Any]) -> str:
    material = {
        "stream":         event.get("stream"),
        "seq":            event.get("seq"),
        "ts_ms":          event.get("ts_ms"),
        "actor":          event.get("actor"),
        "type":           event.get("type"),
        "durability":     event.get("durability"),
        "payload":        event.get("payload"),
        "causes":         event.get("causes") or [],
        "prev_hash":      event.get("prev_hash"),
        "schema_version": event.get("schema_version"),
    }
    return hashlib.sha256(canonicalize(material)).hexdigest()


def spill_problem(event: Dict[str, Any]) -> Optional[str]:
    """A spilled event (payload carries a `payload_spill` marker: its heavy values moved to the object store, the
    marker hashed in their place) must bring the moved values under `payload_spilled`, and they must hash to the
    marker's sha256 with exactly its keys. None when the event is whole; else what is wrong."""
    payload = event.get("payload")
    marker = payload.get("payload_spill") if isinstance(payload, dict) else None
    if not isinstance(marker, dict):
        return "payload_spilled present without a payload_spill marker" if "payload_spilled" in event else None
    if "payload_spilled" not in event:
        why = event.get("payload_spill_error") or "not in the export"
        return f"spilled payload missing ({marker.get('path')}): {why}"
    moved = event["payload_spilled"]
    if not isinstance(moved, dict) or sorted(moved) != sorted(marker.get("keys") or []):
        return "payload_spilled keys differ from the marker's"
    if hashlib.sha256(canonicalize(moved)).hexdigest() != marker.get("sha256"):
        return "payload_spilled does not match the marker's sha256 (altered)"
    return None


# ────────────────────────────────────────────────────────────────────
# 2. Ed25519 signature verify
#
# Signing transcript = ASCII bytes of the lowercase hex content_hash.
# (See /api/ledger/spec §3 for why the hex transcoding rather than
# the raw 32-byte digest.)
# ────────────────────────────────────────────────────────────────────

# Symphoria's ledger signing keys (raw Ed25519 public key, base64), as
# published at /api/ledger/public-keys/history. Add a key here when the
# ledger key rotates (stores/ledger.py LEDGER_SIGNING_KEY_ED25519); keep the
# old ones, they still verify the events they signed.
SYMPHORIA_LEDGER_KEYS = {
    "BKvl11vIYmq1IQlSo3AIEumFXwE6Bbv5r9Uck0fwDbM=": "ed25519-ba120709c63fa9df, valid from 2026-04-24 to 2026-11-28 (GCP)",
    "Y2i5ceAblGgAd9KSWlYUk9VsutXYh1suq4o3Q+VsljE=": "ed25519-be46d89e6126bcc5, valid from 2026-11-28 (Hetzner box, epoch 9)",
}


# The event types the ledger writes as stream fragments (stores/ledger.py
# EVENT_CATALOG "ephemeral"; tests/test_bundle_verifier_origin.py keeps the
# two in step). A fragment is never signed nor chained, so it is the one
# unsigned event that needs no origin; any other type marked "ephemeral" is
# a forger's way to skip the origin check.
EPHEMERAL_TYPES = frozenset({
    "turn.text_patch", "turn.tool_started", "turn.tool_input_chunk", "turn.tool_running", "turn.model_running",
    "arc.doc.writing", "graph.doc.writing", "orch.worker", "orch.budget",
    "presence.joined", "presence.left", "presence.typing", "query.blocked",
    "invite.sent", "invite.accepted", "invite.declined", "join.asked", "join.accepted", "join.declined",
    "merge.asked", "merge.chat_opened", "merge.merged", "merge.declined", "message.posted", "symphoria.mentioned",
})


def key_fingerprint(pubkey_b64: str) -> Optional[str]:
    """sha256 hex of the raw public key bytes; None if it is not base64."""
    try:
        return hashlib.sha256(base64.b64decode(pubkey_b64, validate=True)).hexdigest()
    except Exception:
        return None


def pins_key(pubkey_b64: str) -> bool:
    """True if SYMPHORIA_LEDGER_KEYS holds this key. The api checks the live
    signing key with it at startup: an unpinned key makes every new export's
    verifier exit 4 on its own signatures."""
    fp = key_fingerprint(pubkey_b64)
    return fp is not None and fp in {key_fingerprint(k) for k in SYMPHORIA_LEDGER_KEYS}


def verify_ed25519(content_hash_hex: str, signature_b64: str, pubkey_b64: str) -> bool:
    from nacl.signing import VerifyKey
    from nacl.exceptions import BadSignatureError
    try:
        vk = VerifyKey(base64.b64decode(pubkey_b64))
        vk.verify(content_hash_hex.encode("ascii"), base64.b64decode(signature_b64))
        return True
    except (BadSignatureError, ValueError):
        return False
    except Exception:
        return False


# ────────────────────────────────────────────────────────────────────
# 3. Merkle inclusion — dispatcher (v0 + rfc6962-v1)
# ────────────────────────────────────────────────────────────────────

def _v0_root(leaf_hash: str, siblings: List[Dict[str, str]]) -> str:
    """Legacy v0: pad-by-duplicate, hex-string concat. CVE-2012-2459
    is mitigated for v0 batches by binding (root, tree_size) in the
    signed `ledger.batch.anchored` event, but we still walk the
    audit path here for a basic structural check."""
    current = leaf_hash
    for sib in siblings:
        if sib.get("position") == "left":
            combined = sib["hash"] + current
        else:
            combined = current + sib["hash"]
        current = hashlib.sha256(combined.encode("utf-8")).hexdigest()
    return current


def _rfc6962_leaf_hash(content_hash_hex: str) -> bytes:
    return hashlib.sha256(b"\x00" + bytes.fromhex(content_hash_hex)).digest()


def _rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _rfc6962_root(
    leaf_hash_hex: str,
    siblings: List[Dict[str, str]],
    leaf_index: int,
    tree_size: int,
) -> Optional[str]:
    """RFC 6962 §2.1.1 audit-path verification."""
    if leaf_index < 0 or tree_size <= 0 or leaf_index >= tree_size:
        return None
    fn = leaf_index
    sn = tree_size - 1
    try:
        r = bytes.fromhex(leaf_hash_hex)
    except ValueError:
        return None
    if len(r) != 32:
        return None
    for sib in siblings:
        try:
            p = bytes.fromhex(sib["hash"])
        except (ValueError, KeyError):
            return None
        if len(p) != 32 or sn == 0:
            return None
        if (fn & 1) == 1 or fn == sn:
            r = _rfc6962_node_hash(p, r)
            while (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _rfc6962_node_hash(r, p)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        return None
    return r.hex()


def verify_merkle_proof(event: Dict[str, Any]) -> Tuple[bool, str]:
    """Returns (passed, message). Algorithm dispatched by
    `tree_algorithm` field (defaults to symphoria-v0 for legacy
    bundles)."""
    expected = event.get("merkle_root")
    siblings = event.get("merkle_siblings") or []
    if expected is None:
        return (True, "no merkle proof (event not yet anchored)")
    algo = event.get("tree_algorithm") or TREE_ALGO_V0
    if algo == TREE_ALGO_RFC6962:
        leaf_hex = event.get("leaf_hash") or _rfc6962_leaf_hash(event["content_hash"]).hex()
        leaf_index = event.get("leaf_index")
        tree_size = event.get("tree_size")
        if leaf_index is None or tree_size is None:
            return (False, f"rfc6962-v1 missing leaf_index/tree_size on seq={event.get('seq')}")
        computed = _rfc6962_root(leaf_hex, siblings, leaf_index, tree_size)
        if computed is None:
            return (False, f"rfc6962-v1 verify error on seq={event.get('seq')}")
        if computed != expected:
            return (False, f"merkle root mismatch (rfc6962-v1): {computed} != {expected}")
        return (True, "rfc6962-v1 root matches")
    elif algo == TREE_ALGO_V0:
        computed = _v0_root(event["content_hash"], siblings)
        if computed != expected:
            return (False, f"merkle root mismatch (symphoria-v0): {computed} != {expected}")
        return (True, "symphoria-v0 root matches")
    else:
        return (False, f"unknown tree_algorithm: {algo}")


# ────────────────────────────────────────────────────────────────────
# 4. OpenTimestamps → Bitcoin attestation
#
# Default asks two independent public Esplora APIs (mempool.space,
# blockstream.info) and requires the same block hash from both; the
# header must hash to that block hash and meet its own proof-of-work
# target. --esplora (repeatable) replaces the list, e.g. with a
# self-hosted electrs. All endpoints are read-only, no auth. For users who insist on self-sovereign verification,
# they can run `ots verify` against their own bitcoind alongside
# this script — the .ots file at proofs/batches/<root>.ots is the
# canonical verifiable artifact either way.
# ────────────────────────────────────────────────────────────────────

ESPLORA_DEFAULT = ["https://mempool.space/api", "https://blockstream.info/api"]


class _HeaderShim:
    """Duck-typed Bitcoin block header.

    `python-opentimestamps`'s `BitcoinBlockHeaderAttestation
    .verify_against_blockheader(msg, header)` accesses several
    attributes on its second argument — the canonical type is
    `python-bitcoinlib`'s `CBlockHeader`. To avoid pulling
    `python-bitcoinlib` in as a dep we synthesise a minimal shim
    that exposes the same field names parsed straight from the raw
    80 bytes:

        bytes  0 ..  3  nVersion         (uint32 LE, signed)
        bytes  4 .. 35  hashPrevBlock    (32 bytes, internal byte order)
        bytes 36 .. 67  hashMerkleRoot   (32 bytes, internal byte order)
        bytes 68 .. 71  nTime            (uint32 LE)
        bytes 72 .. 75  nBits            (uint32 LE)
        bytes 76 .. 79  nNonce           (uint32 LE)

    The merkle-root field is what `verify_against_blockheader`
    compares `msg` against, but the attestation also reads `nTime`
    (and possibly `nBits`/`nNonce`) for its informational return.
    """

    def __init__(self, raw: bytes):
        if len(raw) != 80:
            raise ValueError(f"expected 80-byte block header, got {len(raw)}")
        import struct
        (
            self.nVersion,
        ) = struct.unpack("<i", raw[0:4])
        self.hashPrevBlock = raw[4:36]
        self.hashMerkleRoot = raw[36:68]
        (
            self.nTime, self.nBits, self.nNonce,
        ) = struct.unpack("<III", raw[68:80])
        self.raw = raw


def fetch_block_header(height: int, esplora_url: str) -> Tuple[_HeaderShim, str]:
    """Fetch the 80-byte block header at the given Bitcoin height
    from an Esplora-compatible REST API. Returns (header, block_hash_hex)."""
    hash_url = f"{esplora_url}/block-height/{height}"
    try:
        with urllib.request.urlopen(hash_url, timeout=20) as resp:
            block_hash = resp.read().decode("ascii").strip()
    except urllib.error.URLError as e:
        raise RuntimeError(f"could not fetch block-hash for height {height}: {e}")
    header_url = f"{esplora_url}/block/{block_hash}/header"
    try:
        with urllib.request.urlopen(header_url, timeout=20) as resp:
            header_hex = resp.read().decode("ascii").strip()
    except urllib.error.URLError as e:
        raise RuntimeError(f"could not fetch block-header for {block_hash[:16]}…: {e}")
    raw = bytes.fromhex(header_hex)
    check_header_work(raw, block_hash)
    return _HeaderShim(raw), block_hash


# Difficulty 1 target; any real block since 2009 is at least this hard.
_MAX_TARGET = 0xFFFF * 2 ** 208


def check_header_work(raw: bytes, block_hash: str) -> None:
    """The 80 header bytes hash (double SHA-256) to the block hash the
    explorer named, and that hash meets the header's own nBits target.
    A forged header with a chosen Merkle root would need real mining."""
    if len(raw) != 80:
        raise RuntimeError(f"header is {len(raw)} bytes, expected 80")
    h = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1]
    if h.hex() != block_hash.lower():
        raise RuntimeError(f"header hashes to {h.hex()[:16]}…, not block {block_hash[:16]}…")
    bits = int.from_bytes(raw[72:76], "little")
    exp, mant = bits >> 24, bits & 0x007FFFFF
    target = mant * (1 << (8 * (exp - 3))) if exp > 3 else mant >> (8 * (3 - exp))
    if not 0 < target <= _MAX_TARGET or int.from_bytes(h, "big") > target:
        raise RuntimeError(f"block {block_hash[:16]}… does not meet its proof-of-work target")


def fetch_agreed_header(height: int, esplora_urls: List[str]) -> Tuple[_HeaderShim, str]:
    """The header at `height` from every API in the list; all must name
    the same block, else the Bitcoin check fails."""
    got = [fetch_block_header(height, u) for u in esplora_urls]
    hashes = {bh for _, bh in got}
    if len(hashes) != 1:
        raise RuntimeError(
            "explorers disagree on block %d: %s" % (
                height, ", ".join(f"{u} → {bh[:16]}…" for u, (_, bh) in zip(esplora_urls, got))))
    return got[0]


def verify_ots_bitcoin(
    ots_path: Path, expected_digest_hex: str, esplora_url,
) -> Tuple[str, str]:
    """Returns (status, message). Status is 'pass' / 'fail' / 'pending'."""
    from opentimestamps.core.timestamp import DetachedTimestampFile
    from opentimestamps.core.serialize import BytesDeserializationContext
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation

    with open(ots_path, "rb") as f:
        raw = f.read()
    try:
        detached = DetachedTimestampFile.deserialize(BytesDeserializationContext(raw))
    except Exception as e:
        # Bundles exported before 30 Oct 2026 carry a pending batch as one
        # calendar's raw response: a timestamp of the root without the header.
        from opentimestamps.core.op import OpSHA256
        from opentimestamps.core.timestamp import Timestamp
        try:
            ts = Timestamp.deserialize(BytesDeserializationContext(raw), bytes.fromhex(expected_digest_hex))
        except Exception:
            return ("fail", f"not an OpenTimestamps proof ({type(e).__name__})")
        detached = DetachedTimestampFile(OpSHA256(), ts)

    if detached.file_digest.hex() != expected_digest_hex:
        return ("fail",
                f"ots stamps {detached.file_digest.hex()[:16]}…, "
                f"expected {expected_digest_hex[:16]}…")

    bitcoin_attestations = [
        (msg, att)
        for msg, att in detached.timestamp.all_attestations()
        if isinstance(att, BitcoinBlockHeaderAttestation)
    ]
    if not bitcoin_attestations:
        return ("pending", "calendar attestations only — Bitcoin block not yet confirmed")

    last_error: Optional[str] = None
    for msg, att in bitcoin_attestations:
        try:
            urls = [esplora_url] if isinstance(esplora_url, str) else list(esplora_url)
            header, block_hash = fetch_agreed_header(att.height, urls)
            att.verify_against_blockheader(msg, header)
            return ("pass", f"BTC block {att.height} ({block_hash[:16]}…, {len(urls)} explorer(s) agree)")
        except Exception as e:
            last_error = f"block {att.height}: {e}"
    return ("fail", last_error or "Bitcoin attestation present but verify failed")


# ────────────────────────────────────────────────────────────────────
# 5. Top-level verify loop
# ────────────────────────────────────────────────────────────────────

def open_bundle(path: Path) -> Path:
    """Returns the directory path of an extracted bundle. If `path`
    is a zip, extract to a temp dir and return the temp path."""
    if path.is_dir():
        return path
    if path.suffix.lower() == ".zip":
        out = Path(tempfile.mkdtemp(prefix="symphoria-bundle-"))
        with zipfile.ZipFile(path, "r") as zf:
            zf.extractall(out)
        return out
    sys.exit(f"✗ unrecognised bundle path: {path} (expected a directory or .zip)")


def verify_bundle(
    bundle_dir: Path,
    esplora_url: str,
    skip_bitcoin: bool,
    trusted_keys: Optional[List[str]] = None,
    allow_unsigned: bool = False,
) -> int:
    """trusted_keys: extra keys to trust beyond SYMPHORIA_LEDGER_KEYS, each a
    base64 public key or the sha256 hex of one (--key). allow_unsigned:
    accept unsigned events whose origin nothing else establishes (a
    deployment that signs nothing; --allow-unsigned)."""
    manifest_path = bundle_dir / "manifest.json"
    if not manifest_path.exists():
        sys.exit(f"✗ no manifest.json in {bundle_dir}")
    manifest = json.loads(manifest_path.read_text())
    events: List[Dict[str, Any]] = manifest.get("events") or []
    if not events:
        print("⚠ bundle has 0 events — nothing to verify")
        return 0

    # The trust anchor: keys known here, never the bundle's own keys file.
    trusted_pubs: List[str] = list(SYMPHORIA_LEDGER_KEYS)
    trusted_fps = {key_fingerprint(k) for k in trusted_pubs}
    for k in trusted_keys or []:
        k = k.strip()
        if len(k) == 64 and all(c in "0123456789abcdef" for c in k.lower()):
            trusted_fps.add(k.lower())
        elif key_fingerprint(k):
            trusted_pubs.append(k)
            trusted_fps.add(key_fingerprint(k))
    trusted_fps.discard(None)

    # Build {key_id → public_key_b64} map from keys/public-keys.json: which
    # key the bundle says signed, to be checked against trusted_fps.
    keys_path = bundle_dir / "keys" / "public-keys.json"
    keys_by_id: Dict[Optional[str], str] = {}
    current_key: Optional[str] = None
    if keys_path.exists():
        keys_doc = json.loads(keys_path.read_text())
        for k in (keys_doc.get("keys") or []):
            kid = k.get("key_id")
            pub = k.get("public_key_b64")
            if pub:
                keys_by_id[kid] = pub
                if k.get("valid_until") is None:
                    current_key = pub

    print()
    print(f"  Symphoria evidence bundle")
    print(f"  bundle:        {bundle_dir}")
    inv = manifest.get("investigation") or {}
    print(f"  investigation: {inv.get('id') or '?'} — {inv.get('name') or ''}")
    print(f"  events:        {len(events)}")
    print(f"  format:        {manifest.get('format_version')}")
    print()

    # Per-stream chain head; advances ONLY for durable+critical events
    prev_hash_by_stream: Dict[str, Optional[str]] = {}

    n_hash_pass = 0
    n_sig_pass = 0
    n_chain_pass = 0
    n_merkle_pass = 0
    n_btc_pass = 0
    n_btc_pending = 0
    n_btc_anchored = 0   # events expected to have Bitcoin anchor

    failures: List[str] = []
    # Origin: content_hashes signed under a trusted key, and the events
    # whose origin rests on that (content_hash, stream, seq, durability, why).
    signed_trusted: set = set()
    origin_open: List[Tuple[str, str, int, str, str]] = []
    # For the chain-seal pass: content_hash -> (prev_hash, stream, seq), and
    # the anchored events whose Merkle path (and Bitcoin, unless skipped) passed.
    chain_prev: Dict[str, Tuple[Optional[str], str, int]] = {}
    sealing_anchors: List[Tuple[str, bool]] = []   # (content_hash, Bitcoin-confirmed)

    # Cache OTS verification per merkle_root (one .ots file may cover
    # many events from the same batch — only verify Bitcoin once).
    ots_cache: Dict[str, Tuple[str, str]] = {}
    durability_of: Dict[str, str] = {}   # content_hash -> durability as the hashed event says

    for ev in events:
        stream = ev["stream"]
        seq = ev["seq"]
        content_hash = ev["content_hash"]

        # 1. content_hash recompute. Need the full event JSON file.
        event_file = bundle_dir / ev["file"]
        try:
            event_json = json.loads(event_file.read_text())
        except Exception as e:
            failures.append(f"{stream} seq={seq}: event file unreadable ({e})")
            continue
        if recompute_content_hash(event_json) == content_hash:
            n_hash_pass += 1
        else:
            failures.append(f"{stream} seq={seq}: content_hash recompute mismatch")
        problem = spill_problem(event_json)
        if problem:
            failures.append(f"{stream} seq={seq}: {problem}")
        # Durability decides whether an event needs origin and joins the
        # chain: read from the hashed (and signed) event, never the manifest.
        durability = event_json.get("durability") or "durable"
        if (ev.get("durability") or "durable") != durability:
            failures.append(f"{stream} seq={seq}: manifest says durability {ev.get('durability')!r}, "
                            f"the hashed event says {durability!r}")
        durability_of[content_hash] = durability

        # 2. Ed25519 signature
        sig = ev.get("signature")
        if sig:
            kid = ev.get("signing_key_id")
            pub = keys_by_id.get(kid) or current_key
            if pub and key_fingerprint(pub) in trusted_fps and verify_ed25519(content_hash, sig, pub):
                n_sig_pass += 1
                signed_trusted.add(content_hash)
            elif any(verify_ed25519(content_hash, sig, k) for k in trusted_pubs):
                # the bundle's keys file is missing or names another key
                n_sig_pass += 1
                signed_trusted.add(content_hash)
            elif pub and verify_ed25519(content_hash, sig, pub):
                # consistent, but under a key only the bundle vouches for
                n_sig_pass += 1
                origin_open.append((content_hash, stream, seq, durability, "signed by a key this verifier does not know"))
            else:
                failures.append(f"{stream} seq={seq}: signature does not verify")
        else:
            # Unsigned is not a pass by itself: a durable event's origin then
            # rests on a later signed event of its stream (its hash covers
            # this one through prev_hash), checked after the loop. Stream
            # fragments (ephemeral) are outside the chain and need none.
            n_sig_pass += 1
            if durability != "ephemeral":
                origin_open.append((content_hash, stream, seq, durability, "unsigned"))
            elif event_json.get("type") not in EPHEMERAL_TYPES:
                origin_open.append((content_hash, stream, seq, durability,
                                    f"unsigned, marked ephemeral, but {event_json.get('type')!r} is not a stream "
                                    f"fragment type"))

        # 3. Chain link — observed prev_hash matches the last
        # durable+critical content_hash in this stream.
        observed_prev = event_json.get("prev_hash")
        expected_prev = prev_hash_by_stream.get(stream)  # None for first
        if observed_prev == expected_prev:
            n_chain_pass += 1
        else:
            failures.append(
                f"{stream} seq={seq}: chain link broken — prev_hash={observed_prev} expected {expected_prev}"
            )
        if durability != "ephemeral":
            prev_hash_by_stream[stream] = content_hash
            chain_prev[content_hash] = (observed_prev, stream, seq)
        merkle_ok = False

        # 4. Merkle inclusion (only for anchored events)
        if ev.get("merkle_root"):
            ok, msg = verify_merkle_proof(ev)
            if ok:
                n_merkle_pass += 1
                merkle_ok = True
                if skip_bitcoin or not ev.get("ots_proof_file"):
                    sealing_anchors.append((content_hash, False))
            else:
                failures.append(f"{stream} seq={seq}: {msg}")

        # 5. Bitcoin attestation (only for anchored events with .ots file)
        ots_file = ev.get("ots_proof_file")
        if ots_file and not skip_bitcoin:
            n_btc_anchored += 1
            ots_path = bundle_dir / ots_file
            if not ots_path.exists():
                failures.append(f"{stream} seq={seq}: .ots file missing at {ots_file}")
                continue
            cache_key = ev["merkle_root"]
            if cache_key in ots_cache:
                status, msg = ots_cache[cache_key]
            else:
                status, msg = verify_ots_bitcoin(ots_path, ev["merkle_root"], esplora_url)
                ots_cache[cache_key] = (status, msg)
            if status == "pass":
                n_btc_pass += 1
                if merkle_ok:
                    sealing_anchors.append((content_hash, True))
            elif status == "pending":
                n_btc_pending += 1
                if merkle_ok:
                    sealing_anchors.append((content_hash, False))
            else:
                failures.append(f"{stream} seq={seq}: OTS Bitcoin verify failed — {msg}")

    # ── 6. Sealed through the chain ────────────────────────────────
    # An event's content_hash covers its prev_hash, so an anchored event
    # commits to every earlier durable/critical event of its stream. Walk
    # back from each anchor that passed above; whatever is reached is
    # sealed with it. The manifest's "chained" claims must all be reached.
    reached: Dict[str, bool] = {}   # content_hash -> reached from a Bitcoin-confirmed anchor
    anchored_hashes = {h for h, _ in sealing_anchors}
    for h0, btc in sealing_anchors:
        h = (chain_prev.get(h0) or (None,))[0]
        while h and h in chain_prev:
            if h in reached and (reached[h] or not btc):
                break
            reached[h] = btc
            h = chain_prev[h][0]
    for h in anchored_hashes:
        reached.pop(h, None)
    n_chain_claimed = 0
    for ev in events:
        if ev.get("bitcoin_status") != "chained":
            continue
        n_chain_claimed += 1
        if ev["content_hash"] not in reached:
            failures.append(f"{ev['stream']} seq={ev['seq']}: manifest says sealed through the chain, "
                            f"but no verified anchored event reaches it")
    n_ephemeral = sum(1 for e in events if durability_of.get(e["content_hash"], "durable") == "ephemeral")

    # ── 7. Origin ──────────────────────────────────────────────────
    # A trusted signature on an event covers its prev_hash, so it vouches
    # for every earlier hash-chained event of its stream too. Whatever no
    # trusted signature reaches is unproven: a bundle anyone could have made.
    vouched: set = set()
    for h0 in signed_trusted:
        h = (chain_prev.get(h0) or (None,))[0]
        while h and h in chain_prev and h not in vouched:
            vouched.add(h)
            h = chain_prev[h][0]
    origin_missing = [
        o for o in origin_open
        if not (o[3] != "ephemeral" and o[0] in vouched)
        and not (allow_unsigned and o[4].startswith("unsigned"))
    ]
    n_unsigned_allowed = sum(1 for o in origin_open if o[4].startswith("unsigned") and o[0] not in vouched and allow_unsigned)

    # ── Report ─────────────────────────────────────────────────────
    GREEN = "\033[32m"
    RED = "\033[31m"
    DIM = "\033[2m"
    AMBER = "\033[33m"
    OFF = "\033[0m"

    def line(ok: bool, label: str, n: int, total: int):
        sym = f"{GREEN}✓{OFF}" if ok else f"{RED}✗{OFF}"
        print(f"  {sym} {n}/{total} {label}")

    n = len(events)
    line(n_hash_pass == n, "content hashes match the manifest", n_hash_pass, n)
    line(n_sig_pass == n, "Ed25519 signatures verify (or unsigned)", n_sig_pass, n)
    n_origin_total = n - n_ephemeral + sum(1 for o in origin_open if o[3] == "ephemeral")
    line(not origin_missing, "events signed under a Symphoria ledger key known to this verifier, "
         "directly or through the prev_hash chain", n_origin_total - len(origin_missing), n_origin_total)
    if n_unsigned_allowed:
        print(f"  {AMBER}· {n_unsigned_allowed} unsigned events accepted (--allow-unsigned): their origin is not proven{OFF}")
    line(n_chain_pass == n, "prev_hash chain links intact", n_chain_pass, n)
    n_merkle_total = sum(1 for e in events if e.get("merkle_root"))
    if n_merkle_total > 0:
        line(n_merkle_pass == n_merkle_total, "Merkle paths reconstruct", n_merkle_pass, n_merkle_total)
    if skip_bitcoin:
        print(f"  {DIM}· Bitcoin verification skipped (--skip-bitcoin){OFF}")
    elif n_btc_anchored > 0:
        # a batch still waiting for its block is not a failure: it is listed below and the exit code is 3
        line(n_btc_pass + n_btc_pending == n_btc_anchored, "Bitcoin block attestations confirmed", n_btc_pass, n_btc_anchored)
        if n_btc_pending > 0:
            print(f"  {AMBER}↻ {n_btc_pending} pending — calendar awaiting Bitcoin block{OFF}")
    else:
        print(f"  {DIM}· no events anchored to Bitcoin yet{OFF}")
    n_chainable = n - n_ephemeral
    n_sealed = len(anchored_hashes) + len(reached)
    if anchored_hashes:
        n_chain_ok = sum(1 for e in events if e.get("bitcoin_status") == "chained" and e["content_hash"] in reached)
        if skip_bitcoin:
            where = f"{n_sealed}/{n_chainable} hash-chained events reach an anchor; Bitcoin not checked"
        else:
            n_conf = sum(1 for _, btc in sealing_anchors if btc) + sum(1 for v in reached.values() if v)
            where = (f"{n_conf}/{n_chainable} hash-chained events sealed in a confirmed Bitcoin block"
                     + (f", {n_sealed - n_conf} waiting for their block" if n_sealed > n_conf else ""))
        print(f"  {GREEN}✓{OFF} {len(reached)} more events sealed through the prev_hash chain by an anchored "
              f"event ({where})")
        if n_chain_claimed:
            line(n_chain_ok == n_chain_claimed, "of the manifest's chain seals recomputed", n_chain_ok, n_chain_claimed)
    if n_ephemeral:
        print(f"  {DIM}· {n_ephemeral} stream fragments (ephemeral): outside the chain, not sealed{OFF}")

    # ── 6. Evidence hash check ──────────────────────────────────────
    # For every archived citation and vault item embedded in the
    # bundle, recompute SHA-256 of the bytes on disk and compare
    # against the hash recorded in the corresponding index. Catches:
    #   - a tampered archived-page markdown vs. the chain
    #   - a swapped vault file (bytes don't hash to vault_sha)
    n_ev_total = 0
    n_ev_pass = 0
    citations_idx = bundle_dir / "evidence" / "citations" / "index.json"
    if citations_idx.exists():
        try:
            cidx = json.loads(citations_idx.read_text())
            for entry in cidx:
                if entry.get("status") != "success":
                    continue
                # Locate the archived markdown for this URL hash.
                uh = entry.get("url_hash") or ""
                md_path = bundle_dir / "evidence" / "citations" / f"{uh[:16]}.md"
                if not md_path.exists():
                    continue
                # Prefer file_sha256 (bundle-bytes hash) when present —
                # it's a direct property of the file. Fall back to
                # content_hash with frontmatter-strip for older bundles.
                expected_file = entry.get("file_sha256")
                expected_content = entry.get("content_hash")
                if not expected_file and not expected_content:
                    continue
                n_ev_total += 1
                raw_bytes = md_path.read_bytes()
                if expected_file:
                    actual = hashlib.sha256(raw_bytes).hexdigest()
                    if actual == expected_file:
                        n_ev_pass += 1
                    else:
                        failures.append(
                            f"evidence/citations/{uh[:16]}.md: file_sha256 mismatch "
                            f"(expected={expected_file[:16]}…, got={actual[:16]}…)"
                        )
                else:
                    body = raw_bytes.decode("utf-8", errors="replace")
                    # Strip the YAML front-matter we added at export time so
                    # the hash matches the raw Firestore content.
                    if body.startswith("---\n"):
                        fm_end = body.find("\n---\n")
                        if fm_end != -1:
                            body = body[fm_end + 5:]
                            if body.startswith("\n"):
                                body = body[1:]
                    actual = hashlib.sha256(body.encode("utf-8")).hexdigest()
                    if actual == expected_content:
                        n_ev_pass += 1
                    else:
                        failures.append(
                            f"evidence/citations/{uh[:16]}.md: content_hash mismatch "
                            f"(expected={expected_content[:16]}…, got={actual[:16]}…)"
                        )
            # The archiver's capture of each page: every file it lists in
            # its manifest must hash to the sha256 written there (the
            # manifest itself is what the RFC 3161 tokens sign; README).
            for entry in cidx:
                folder = (entry.get("capture") or {}).get("folder") or ""
                if not folder.startswith("evidence/captures/") or ".." in folder:
                    continue
                man_path = bundle_dir / folder / "manifest.json"
                if not man_path.exists():
                    continue
                for f in json.loads(man_path.read_text()).get("files") or []:
                    name = str(f.get("name") or "")
                    fp = bundle_dir / folder / name
                    if "/" in name or not fp.exists():
                        continue
                    n_ev_total += 1
                    actual = hashlib.sha256(fp.read_bytes()).hexdigest()
                    if actual == f.get("sha256"):
                        n_ev_pass += 1
                    else:
                        failures.append(f"{folder}{name}: sha256 differs from the capture manifest (got {actual[:16]}…)")
        except Exception as exc:
            failures.append(f"evidence/citations/index.json unreadable: {exc}")
    vault_idx = bundle_dir / "evidence" / "vault" / "index.json"
    if vault_idx.exists():
        try:
            vidx = json.loads(vault_idx.read_text())
            for entry in vidx:
                raw_rel = entry.get("raw_path")
                if not raw_rel:
                    continue
                raw_path = bundle_dir / raw_rel
                if not raw_path.exists():
                    continue
                n_ev_total += 1
                actual = hashlib.sha256(raw_path.read_bytes()).hexdigest()
                if actual == (entry.get("vault_sha") or ""):
                    n_ev_pass += 1
                else:
                    failures.append(
                        f"{raw_rel}: vault_sha mismatch (got {actual[:16]}…)"
                    )
        except Exception as exc:
            failures.append(f"evidence/vault/index.json unreadable: {exc}")
    if n_ev_total > 0:
        line(n_ev_pass == n_ev_total, "evidence bytes hash to chain", n_ev_pass, n_ev_total)
    else:
        print(f"  {DIM}· no archived evidence embedded in bundle{OFF}")
    print()

    if failures:
        print(f"{RED}Failures ({len(failures)}):{OFF}")
        for f in failures[:50]:
            print(f"  - {f}")
        if len(failures) > 50:
            print(f"  …and {len(failures) - 50} more")
        print()
        print(f"{RED}✗ bundle did NOT fully verify.{OFF}")
        return 1

    if not signed_trusted and not allow_unsigned and not origin_missing:
        # every event passed only as an unsigned stream fragment: nothing
        # here is Symphoria's word, so there is no origin to report
        origin_missing = [(None, "(bundle)", "-", "", "no event is signed under a Symphoria ledger key this "
                                                      "verifier knows; stream fragments alone prove nothing")]
    if origin_missing:
        print(f"{RED}Origin not established ({len(origin_missing)}):{OFF}")
        for _, st, sq, _, why in origin_missing[:20]:
            print(f"  - {st} seq={sq}: {why}")
        if len(origin_missing) > 20:
            print(f"  …and {len(origin_missing) - 20} more")
        print()
        print(f"{RED}✗ origin not established: the bundle is consistent, but these events are not signed under a "
              f"Symphoria ledger key this verifier knows, so anyone could have made them.{OFF}")
        print(f"{DIM}   Known keys: {', '.join(SYMPHORIA_LEDGER_KEYS.values())}. Symphoria publishes its keys at "
              f"https://api.symphoria.ai/api/ledger/public-keys/history; pass one you fetched yourself with --key.{OFF}")
        return 4

    if n_btc_pending > 0:
        print(f"{AMBER}↻ verification incomplete — some events pending Bitcoin block confirmation.{OFF}")
        print(f"{DIM}   re-run after the next Bitcoin block (~10 min on average).{OFF}")
        return 3

    if n_unsigned_allowed:
        # --allow-unsigned: consistent, but some events have no proven origin
        print(f"{AMBER}✓ Bundle consistent, but {n_unsigned_allowed} unsigned events were accepted (--allow-unsigned): "
              f"who wrote them is not proven.{OFF}")
        return 0
    signed = "Bundle verified: its records are signed under Symphoria's ledger key" + (
        f" ({n_ephemeral} unsigned stream fragments are not)" if n_ephemeral else "")
    if skip_bitcoin:
        print(f"{GREEN}✓ {signed}. Bitcoin not checked (--skip-bitcoin).{OFF}")
        return 0
    if n_btc_pass == 0:
        print(f"{GREEN}✓ {signed}. No event is confirmed in a Bitcoin block yet, so when it was written rests on "
              f"Symphoria's word.{OFF}")
        return 0
    print(f"{GREEN}✓ Bundle verified end-to-end. Bitcoin says so.{OFF}")
    return 0


# ────────────────────────────────────────────────────────────────────
# CLI
# ────────────────────────────────────────────────────────────────────

def main() -> int:
    p = argparse.ArgumentParser(
        description="Verify a Symphoria evidence bundle against the public Bitcoin chain.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python verifier.py ./bundle/\n"
            "  python verifier.py investigation.zip\n"
            "  python verifier.py investigation.zip --esplora http://127.0.0.1:3000  # your own electrs\n"
            "  python verifier.py investigation.zip --skip-bitcoin\n"
        ),
    )
    p.add_argument("bundle", type=Path, help="Path to the bundle directory or .zip file")
    p.add_argument(
        "--esplora", action="append",
        help="Esplora-compatible REST API for Bitcoin block headers; repeat to require several "
             f"to agree (default: {' and '.join(ESPLORA_DEFAULT)})",
    )
    p.add_argument(
        "--skip-bitcoin", action="store_true",
        help="Skip Bitcoin block-header lookup. Cryptographic checks (hash, sig, chain, Merkle) still run.",
    )
    p.add_argument(
        "--key", action="append", metavar="KEY",
        help="Also trust this Ed25519 public key (base64, or the sha256 hex of its raw bytes), e.g. one you "
             "fetched from https://api.symphoria.ai/api/ledger/public-keys/history; repeatable",
    )
    p.add_argument(
        "--allow-unsigned", action="store_true",
        help="Accept unsigned events nothing else vouches for (a deployment that signs nothing). "
             "Their origin is then not proven.",
    )
    args = p.parse_args()

    _require_pynacl()
    if not args.skip_bitcoin:
        _require_opentimestamps()

    bundle_dir = open_bundle(args.bundle)
    return verify_bundle(bundle_dir, args.esplora or ESPLORA_DEFAULT, args.skip_bitcoin,
                         trusted_keys=args.key, allow_unsigned=args.allow_unsigned)


if __name__ == "__main__":
    sys.exit(main())
