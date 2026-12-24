"""Blockchain-like immutable edit & provenance ledger (`aidf/ledger.json`) for AIDF v0.2.

Every edit made to any semantic node, table cell, formula, policy toggle, or redaction
by a human or AI agent appends a cryptographically linked block containing:
- SHA-256 `prev_hash` + `block_hash` (tamper-evident hash chain)
- Full document snapshot `merkle_root`
- Structured diff `ops[]` (`op`, `target`, `path`, `before`, `after`)
- Actor identity (`human` | `agent` | `system`, optional `model`)
- Dual **hybrid post-quantum signature** (`ECDSA-P256-SHA256` + `SLH-DSA-SHA2-128f`)

Supports full verification, block diff inspection, and time-travel state reconstruction!
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List, Optional

from .crypto import (
    HYBRID_SCHEME,
    HybridKeyPair,
    canonical_json,
    hybrid_sign_bytes,
    hybrid_verify_signature,
    sha256_hex,
)

GENESIS_PREV_HASH = "0" * 64


def _block_hash_core(block: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "index": block["index"],
        "timestamp": block["timestamp"],
        "prev_hash": block["prev_hash"],
        "merkle_root": block["merkle_root"],
        "actor": block["actor"],
        "action": block["action"],
        "reason": block["reason"],
        "ops": block["ops"],
    }


def compute_block_hash(block: Dict[str, Any]) -> str:
    return sha256_hex(b"aidf-block-v0.2:" + canonical_json(_block_hash_core(block)))


def create_genesis_ledger(
    doc_id: str,
    merkle_root: str,
    keypair: HybridKeyPair,
    created_at: str,
    author_name: str,
    aidf_version: str = "0.2.0",
    reason: str = "Initial genesis seal with hybrid ECDSA-P256 + FIPS 205 SLH-DSA-SHA2-128f signature.",
) -> Dict[str, Any]:
    block: Dict[str, Any] = {
        "index": 0,
        "timestamp": created_at,
        "prev_hash": GENESIS_PREV_HASH,
        "merkle_root": merkle_root,
        "actor": {
            "id": f"actor:{sha256_hex(author_name.encode('utf-8'))[:10]}",
            "name": author_name,
            "kind": "human",
            "model": None,
        },
        "action": "genesis.seal",
        "reason": reason,
        "ops": [{"op": "seal", "target": "document", "path": "/", "before": None, "after": merkle_root}],
    }
    bh = compute_block_hash(block)
    block["block_hash"] = bh
    block["signature"] = hybrid_sign_bytes(f"AIDF-BLOCK-v0.2:{bh}".encode("utf-8"), keypair, created_at)
    return {
        "aidf_version": aidf_version,
        "doc_id": doc_id,
        "chain_algorithm": "SHA-256",
        "signature_scheme": HYBRID_SCHEME,
        "height": 1,
        "head_hash": bh,
        "blocks": [block],
    }


def append_edit_block(
    ledger: Dict[str, Any],
    merkle_root: str,
    actor_name: str,
    actor_kind: str,
    action: str,
    reason: str,
    ops: List[Dict[str, Any]],
    keypair: HybridKeyPair,
    timestamp: str,
    actor_model: Optional[str] = None,
) -> Dict[str, Any]:
    """Append a new PQ-hybrid signed edit block onto the document ledger."""
    new_ledger = copy.deepcopy(ledger)
    blocks = new_ledger["blocks"]
    prev_block = blocks[-1]

    block: Dict[str, Any] = {
        "index": len(blocks),
        "timestamp": timestamp,
        "prev_hash": prev_block["block_hash"],
        "merkle_root": merkle_root,
        "actor": {
            "id": f"actor:{actor_kind}:{sha256_hex(actor_name.encode('utf-8'))[:10]}",
            "name": actor_name,
            "kind": actor_kind if actor_kind in ("human", "agent", "system") else "human",
            "model": actor_model,
        },
        "action": action,
        "reason": reason,
        "ops": ops,
    }
    bh = compute_block_hash(block)
    block["block_hash"] = bh
    block["signature"] = hybrid_sign_bytes(f"AIDF-BLOCK-v0.2:{bh}".encode("utf-8"), keypair, timestamp)

    blocks.append(block)
    new_ledger["height"] = len(blocks)
    new_ledger["head_hash"] = bh
    return new_ledger


def verify_ledger(ledger: Dict[str, Any], verify_signatures: bool = True) -> Dict[str, Any]:
    """Verify hash-chain linkage, block hashes, head hash, and PQ-hybrid block signatures."""
    blocks = ledger.get("blocks", [])
    if not blocks:
        return {"valid": False, "reason": "Empty ledger", "height": 0, "block_results": []}

    prev = GENESIS_PREV_HASH
    all_ok = True
    results: List[Dict[str, Any]] = []

    for i, blk in enumerate(blocks):
        index_ok = blk.get("index") == i
        link_ok = blk.get("prev_hash") == prev
        recomputed = compute_block_hash(blk)
        hash_ok = recomputed == blk.get("block_hash")

        sig_res = {"ecdsa_ok": True, "pq_ok": True, "hybrid_ok": True}
        if verify_signatures:
            msg = f"AIDF-BLOCK-v0.2:{blk.get('block_hash', '')}".encode("utf-8")
            sig_res = hybrid_verify_signature(msg, blk.get("signature", {}))

        blk_ok = bool(index_ok and link_ok and hash_ok and sig_res["hybrid_ok"])
        if not blk_ok:
            all_ok = False
        results.append({
            "index": i,
            "action": blk.get("action"),
            "actor": blk.get("actor", {}).get("name"),
            "actor_kind": blk.get("actor", {}).get("kind"),
            "link_ok": link_ok,
            "hash_ok": hash_ok,
            "ecdsa_ok": sig_res["ecdsa_ok"],
            "pq_ok": sig_res["pq_ok"],
            "valid": blk_ok,
        })
        prev = blk.get("block_hash", "")

    head_ok = ledger.get("head_hash") == prev and ledger.get("height") == len(blocks)
    if not head_ok:
        all_ok = False

    return {
        "valid": all_ok,
        "head_ok": head_ok,
        "height": len(blocks),
        "head_hash": prev,
        "block_results": results,
    }


def reconstruct_node_history(ledger: Dict[str, Any], target_node_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """Return chronological edit ops filtered optionally to a single semantic node."""
    history: List[Dict[str, Any]] = []
    for blk in ledger.get("blocks", []):
        for op in blk.get("ops", []):
            if target_node_id is None or op.get("target") == target_node_id:
                history.append({
                    "block_index": blk["index"],
                    "timestamp": blk["timestamp"],
                    "actor": blk["actor"],
                    "action": blk["action"],
                    "reason": blk["reason"],
                    "block_hash": blk["block_hash"],
                    "op": op,
                })
    return history


def apply_ops_reverse(current_semantic: Dict[str, Any], ledger: Dict[str, Any], to_block_index: int) -> Dict[str, Any]:
    """Time-travel: reconstruct semantic AST at historical block `to_block_index` by reversing ops."""
    sem = copy.deepcopy(current_semantic)
    nodes = sem.setdefault("nodes", [])
    reading_order = sem.setdefault("reading_order", [])
    node_map = {n["id"]: n for n in nodes}
    blocks = ledger.get("blocks", [])

    for blk in reversed(blocks):
        if blk["index"] <= to_block_index:
            break
        for op in reversed(blk.get("ops", [])):
            kind = op.get("op")
            target = op.get("target")
            path = op.get("path", "")
            if not target:
                continue

            # Reverse node addition -> remove it
            if kind == "add":
                if target in node_map:
                    del node_map[target]
                    nodes[:] = [n for n in nodes if n["id"] != target]
                    reading_order[:] = [nid for nid in reading_order if nid != target]
                continue

            # Reverse node deletion -> restore snapshot if available
            if kind == "remove":
                if target not in node_map:
                    snap = op.get("before_node")
                    restored = copy.deepcopy(snap) if isinstance(snap, dict) else {
                        "id": target,
                        "parent_id": "doc_root",
                        "children": [],
                        "type": "paragraph",
                        "order": max((int(n.get("order", 0)) for n in nodes), default=0) + 1,
                        "page": 0,
                        "bbox": [46, 54, 566, 740],
                        "trust_zone": "TRUSTED_AUTHORED",
                        "sensitivity": [],
                        "text": str(op.get("before") or ""),
                    }
                    nodes.append(restored)
                    node_map[target] = restored
                    if target not in reading_order:
                        reading_order.append(target)
                continue

            if target not in node_map:
                continue
            node = node_map[target]
            if kind in ("replace", "redact") and "before" in op:
                if path == "/text":
                    node["text"] = op["before"]
                    if kind == "redact" and op.get("before") != "[SCRUBBED]":
                        node["redacted"] = False
                elif path == "/trust_zone":
                    node["trust_zone"] = op["before"]
                elif path == "/label":
                    node["label"] = op["before"]
                elif path.startswith("/table/rows/"):
                    parts = path.split("/")
                    if len(parts) == 5 and "table" in node:
                        row_i = int(parts[3])
                        col_k = parts[4]
                        if row_i < len(node["table"].get("rows", [])):
                            node["table"]["rows"][row_i][col_k] = op["before"]
    return sem
