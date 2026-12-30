"""External, reviewer-signed checkpoints for an exact PDF and its history.

The registry is kept off the document path. Operators pin its exact digest in a
separate deployment configuration and keep the prior snapshots for recovery.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
from typing import Any, Dict, Optional

from .container import AIDFContainer, load_container, verify_container
from .crypto import (
    HYBRID_SCHEME, HybridKeyPair, canonical_json, hybrid_sign_bytes,
    hybrid_verify_signature, load_trusted_keys, match_trusted_signer, sha256_hex,
)
from .trust import key_fingerprint


_DOMAIN = b"aidf-reviewed-pdf-v1\x00"
_MAX_REGISTRY = 16 * 1024 * 1024
_DIGEST = re.compile(r"[0-9a-f]{64}")


def _identity(doc: AIDFContainer, name: str) -> Dict[str, Any]:
    if Path(name).name != name or not name.endswith(".pdf"):
        raise ValueError("Review requires a PDF basename.")
    return {
        "format": "aidf-reviewed-pdf-v1",
        "filename": name,
        "file_sha256": sha256_hex(doc.pdf_bytes),
        "file_bytes": len(doc.pdf_bytes),
        "doc_id": doc.manifest["doc_id"],
        "publisher": key_fingerprint(doc.provenance["signature"]),
        "ledger_head": doc.ledger["head_hash"],
        "ledger_height": doc.ledger["height"],
        "state_head": doc.state["head_event_hash"],
        "state_events": len(doc.state["events"]),
    }


def _authenticated(record: dict, keys: Any, name: str) -> dict:
    payload, sig = record["payload"], record["signature"]
    if (payload.get("format") != "aidf-reviewed-pdf-v1" or payload["filename"] != name
            or sig.get("sig_version") != 2 or sig.get("scheme") != HYBRID_SCHEME
            or key_fingerprint(sig) == payload["publisher"]
            or not match_trusted_signer(sig, load_trusted_keys(keys))):
        raise ValueError("Checkpoint requires a trusted reviewer distinct from the publisher.")
    if not hybrid_verify_signature(_DOMAIN + canonical_json(payload), sig)["hybrid_ok"]:
        raise ValueError("Invalid checkpoint signature.")
    return payload


def verify_checkpoint(doc: AIDFContainer, record: dict, checkpoint_keys: Any, *, filename: str) -> dict:
    """Check a pinned record against a parsed snapshot. Check author trust separately."""
    try:
        payload = _authenticated(record, checkpoint_keys, filename)
        identity = _identity(doc, filename)
        if any(payload.get(k) != v for k, v in identity.items()):
            raise ValueError("The PDF or its history differs from the checkpoint.")
        return {"valid": True, "scope": "complete_pdf", "file_sha256": identity["file_sha256"],
                "ledger_head": identity["ledger_head"], "reviewer": key_fingerprint(record["signature"])}
    except (KeyError, IndexError, AttributeError, TypeError, ValueError, OverflowError) as exc:
        return {"valid": False, "scope": "complete_pdf", "error": str(exc)}


def _unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("Duplicate checkpoint field.")
        result[k] = v
    return result


def read_registry(path: Path, root: str) -> dict:
    """Require an independent pin, including when the PDF and registry are rolled back together."""
    with path.open("rb") as stream:
        raw = stream.read(_MAX_REGISTRY + 1)
    if len(raw) > _MAX_REGISTRY or sha256_hex(raw) != root:
        raise ValueError("Registry is oversized or does not match the independent checkpoint root.")
    records = json.loads(raw, object_pairs_hook=_unique)
    if not isinstance(records, dict) or not records:
        raise ValueError("Expected a nonempty checkpoint registry.")
    return records


def _extends(doc: AIDFContainer, prior: dict) -> bool:
    blocks, events = doc.ledger["blocks"], doc.state["events"]
    height, count = prior["ledger_height"], prior["state_events"]
    return (type(height) is int and 1 <= height <= len(blocks)
            and blocks[height - 1]["block_hash"] == prior["ledger_head"]
            and type(count) is int and 0 <= count <= len(events)
            and (events[count - 1]["event_hash"] if count else "0" * 64) == prior["state_head"])


def approve_file(pdf: Path, output: Path, *, reviewer: HybridKeyPair, trusted_keys: Any,
                 checkpoint_keys: Any, reviewed_sha256: str, previous: Optional[Path] = None,
                 checkpoint_root: Optional[str] = None) -> dict:
    """Publish a new snapshot exclusively after an operator reviews the exact bytes."""
    if pdf.is_symlink() or not pdf.is_file() or output.resolve().is_relative_to(pdf.parent.resolve()):
        raise ValueError("Use a regular PDF and keep the approval registry outside its directory.")
    if (previous is None) != (checkpoint_root is None):
        raise ValueError("Supply --previous and its independently pinned --checkpoint-root together.")
    records = read_registry(previous, checkpoint_root) if previous is not None else {}
    with pdf.open("rb") as stream:
        data = stream.read(100 * 1024 * 1024 + 1)
    if (len(data) > 100 * 1024 * 1024 or not _DIGEST.fullmatch(reviewed_sha256)
            or sha256_hex(data) != reviewed_sha256):
        raise ValueError("PDF is oversized or differs from the digest reviewed by the operator.")
    doc = load_container(data)
    report = verify_container(doc, trusted_keys=trusted_keys)
    if not report["strict_valid"]:
        raise ValueError("Review blocked by " + ", ".join(report["review_reasons"]))
    payload = _identity(doc, pdf.name)
    reviewers = load_trusted_keys(checkpoint_keys)
    if not reviewers or key_fingerprint(reviewer.public_bundle()) == payload["publisher"]:
        raise ValueError("Use an independently trusted reviewer key.")
    if pdf.name in records:
        prior = _authenticated(records[pdf.name], reviewers, pdf.name)
        if not _extends(doc, prior):
            raise ValueError("Current ledger or event history does not extend the pinned checkpoint.")
    payload["previous_registry_sha256"] = checkpoint_root
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    record = {"payload": payload, "signature": hybrid_sign_bytes(_DOMAIN + canonical_json(payload), reviewer, now)}
    if not verify_checkpoint(doc, record, reviewers, filename=pdf.name)["valid"]:
        raise ValueError("Reviewer signature or trust check failed.")
    records[pdf.name] = record
    raw = canonical_json(records) + b"\n"
    if len(raw) > _MAX_REGISTRY:
        raise ValueError("Checkpoint registry exceeds 16 MiB.")
    # Never replace a prior checkpoint. A partial write cannot produce a returned pin.
    with os.fdopen(os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return {"checkpoint_root": sha256_hex(raw), "filename": pdf.name,
            "file_sha256": payload["file_sha256"], "ledger_head": payload["ledger_head"]}
