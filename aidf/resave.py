"""Compare reader rewrites and issue a new signed revision of a reviewed original.

Only an approved original contributes PDF objects or layer content to the output.
The externally supplied copy contributes a digest and local comparison evidence.
"""
from __future__ import annotations

import copy
import io
import json
import os
import re
from pathlib import Path
from typing import Any, Optional

from .checkpoint import _unique, read_registry, verify_checkpoint
from .attachment_names import layer_name, portable_names
from .container import (
    _build_provenance, _json_bytes, _utc_now, load_container, verify_container,
)
from .crypto import HybridKeyPair, canonical_json, load_trusted_keys, sha256_hex
from .ledger import append_edit_block
from .pdf_engine import (
    _append_pdf_objects, _embedded_json_stream, _parse_xref_and_trailer, build_xmp_metadata,
)
from .standards import build_c2pa_manifest
from .trust import key_fingerprint

_LIMIT = 64 * 1024 * 1024
_REVISED = ("manifest", "semantic", "provenance", "ledger", "state", "c2pa")


def _snapshot(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file() or path.suffix.lower() != ".pdf":
        raise ValueError("Expected a regular PDF file.")
    with path.open("rb") as stream:
        data = stream.read(_LIMIT + 1)
    if not 0 < len(data) <= _LIMIT:
        raise ValueError("The PDF is empty or exceeds 64 MiB.")
    return data


def _reader_evidence(path, original, returned, rendering):
    """An operator's second renderer can veto a match. It cannot confer trust."""
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular reader report.")
    with path.open("rb") as stream:
        raw = stream.read(128 * 1024 + 1)
    if len(raw) > 128 * 1024:
        raise ValueError("Oversized reader report.")
    try:
        report = json.loads(raw, object_pairs_hook=_unique)
    except RecursionError as exc:
        raise ValueError("Invalid reader report.") from exc
    if (not isinstance(report, dict) or report.get("format") != "aidf-reader-v1"
            or report.get("reference_sha256") != original or report.get("returned_sha256") != returned
            or report.get("dpi") != 144):
        raise ValueError("Reader report does not describe this pair of files at 144 dpi.")
    for side in ("reference", "candidate"):
        pages = report.get(side)
        if (not isinstance(pages, list) or len(pages) != rendering[side + "_pages"]
                or any(not isinstance(h, str) or not re.fullmatch("[a-f0-9]{64}", h) for h in pages)):
            raise ValueError("Expected one reader pixel digest per page.")
    a, b = report["reference"], report["candidate"]
    changed = [i+1 for i in range(max(len(a), len(b))) if a[i:i+1] != b[i:i+1]]
    return {"report_sha256": sha256_hex(raw), "match": not changed, "different_pages": changed}


def _reference(reference, trusted_keys, approved_files, checkpoint_keys, checkpoint_root):
    checkpoint_args = (approved_files, checkpoint_keys, checkpoint_root)
    pinned = any(arg is not None for arg in checkpoint_args)
    publishers = load_trusted_keys(trusted_keys) if trusted_keys is not None else None
    source = _snapshot(reference)
    if pinned:
        if not all(checkpoint_args) or not publishers:
            raise ValueError("Provide publisher and reviewer keys, an approval registry and its independent root.")
        record = read_registry(Path(approved_files), checkpoint_root).get(reference.name)
        if not record or record["payload"]["file_sha256"] != sha256_hex(source):
            raise ValueError("Reference does not match the pinned approval.")
    doc = load_container(source)
    checks = verify_container(doc, publishers)
    if checks["locked"] or not checks["valid"]:
        raise ValueError("Reference must be an intact, unlocked original with an accepted publisher.")
    if pinned and not verify_checkpoint(doc, record, checkpoint_keys, filename=reference.name)["valid"]:
        raise ValueError("Reference review signature or reviewer trust failed.")
    return doc, checks, publishers, pinned


def _write_new(output, data):
    with os.fdopen(os.open(output, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600), "w+b") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
        stream.seek(0)
        if stream.read(len(data) + 1) != data:
            raise OSError("Written PDF failed byte-for-byte verification.")


def copy_approved(reference: Path, output: Path, *, trusted_keys: Any, approved_files: Path,
                  checkpoint_keys: Any, checkpoint_root: str) -> dict:
    """Copy only approved bytes without a PDF writer or a signing key."""
    reference, output = Path(reference), Path(output)
    if not checkpoint_root or output.name != reference.name:
        raise ValueError("Require a pinned approval and the original filename in a new location.")
    doc, checks, _, pinned = _reference(reference, trusted_keys, approved_files, checkpoint_keys, checkpoint_root)
    if not pinned or not checks["strict_valid"]:
        raise ValueError("Copy requires a strictly verified, approved original.")
    _write_new(output, doc.pdf_bytes)
    return {"status": "copied_approved_original", "file_sha256": checks["file_sha256"]}


def _compare(reference, candidate, trusted_keys, approved_files, checkpoint_keys, checkpoint_root,
             reader_report, reviewed_sha256=None):
    from .attachment_compare import compare_attachments
    from .render_compare import render_comparison

    doc, checks, publishers, pinned = _reference(reference, trusted_keys, approved_files, checkpoint_keys,
                                                checkpoint_root)
    source = doc.pdf_bytes
    returned = _snapshot(candidate)
    returned_hash = sha256_hex(returned)
    if reviewed_sha256 is not None and reviewed_sha256 != returned_hash:
        raise ValueError("The returned PDF differs from the operator-reviewed digest.")
    inventory = compare_attachments(source, returned, doc.raw_layers)
    rendering = render_comparison(source, returned)
    same = source == returned
    original_length = doc.manifest.get("original_pdf_prefix_len")
    prefix = None if checks["source_pdf_status"] != "matched" else (
        source[:original_length] == returned[:original_length])
    reasons = []
    if reader_report is not None:
        evidence = _reader_evidence(reader_report, checks["file_sha256"], returned_hash, rendering)
        rendering["additional_reader"] = evidence
        if not evidence["match"]:
            reasons.append("reader_pixel_mismatch")
    if not inventory["match"]:
        reasons.append("attachment_mismatch")
    for field in ("pixel", "geometry", "text"):
        if not rendering[field + "_match"]:
            reasons.append(field + "_mismatch")
    if inventory["pdf_signature_status"] != "absent":
        reasons.append("pdf_signature_requires_separate_review")
    if inventory["interactive_content"]:
        reasons.append("interactive_content_requires_separate_review")
    if not checks["strict_valid"]:
        reasons.append("reference_requires_strict_review")
    if not pinned:
        reasons.append("missing_reference_checkpoint")
    if pinned and same and reference.name != candidate.name:
        reasons.append("checkpoint_filename_changed")
    if not same and not reasons:
        try:
            _revision_targets(doc)
        except (ValueError, TypeError, KeyError, AttributeError):
            reasons.append("unsupported_original_revision")
    eligible = not same and not reasons and rendering["match"]
    # No changed bytes ever satisfy either verification verdict. Even a byte
    # copy renamed under another basename cannot use the pinned approval.
    valid = (same and "reader_pixel_mismatch" not in reasons
             and (not pinned or (checks["strict_valid"] and reference.name == candidate.name)))
    status = "identical" if valid else "review_for_reissue" if eligible else "hold"
    return doc, publishers, {
        "scope": "resave_comparison", "status": status, "valid": valid,
        "strict_valid": valid and pinned and checks["strict_valid"], "exact_bytes": same,
        "checkpoint_matches_copy": pinned and valid,
        "reference_sha256": checks["file_sha256"], "file_sha256": returned_hash,
        "reference_publisher": checks["signer_fingerprint"], "reference_checkpoint": pinned,
        "reference_review_reasons": checks["review_reasons"],
        "signed_layers_match": inventory["layers_match"], "source_prefix_matches": prefix,
        "attachments": inventory, "rendering": rendering,
        "eligible_for_reissue": eligible, "review_reasons": reasons,
    }


def compare_resave(reference: Path, candidate: Path, *, trusted_keys: Any = None,
                   approved_files: Optional[Path] = None, checkpoint_keys: Any = None,
                   checkpoint_root: Optional[str] = None, reader_report: Optional[Path] = None) -> dict:
    """Measure identity, active attachments, page geometry, text and PDFium pixels."""
    return _compare(Path(reference), Path(candidate), trusted_keys, approved_files,
                    checkpoint_keys, checkpoint_root, reader_report)[2]


def _revision_targets(doc):
    """Check that the approved original supports an incremental revision before signing."""
    from pypdf import PdfReader
    from pypdf.generic import IndirectObject

    reader = PdfReader(io.BytesIO(doc.pdf_bytes), strict=True)
    catalog = reader.root_object
    pending = {layer_name(k, portable_names(doc.manifest)): k for k in _REVISED}
    objects = {}

    def record(ref, layer):
        if (not isinstance(ref, IndirectObject) or ref.generation != 0 or ref.idnum in objects):
            raise ValueError("Unsupported or ambiguous original stream reference.")
        objects[ref.idnum] = layer

    for ref in catalog["/AF"]:
        spec = ref.get_object()
        name = str(spec.get("/UF", spec.get("/F")))
        if name in pending:
            embedded = spec["/EF"]
            target = embedded.raw_get("/F" if "/F" in embedded else "/UF")
            if "/UF" in embedded and embedded.raw_get("/UF") != target:
                raise ValueError("The original file specification has conflicting targets.")
            record(target, pending.pop(name))
    if pending:
        raise ValueError("Incomplete original AIDF layer set.")
    if "/Metadata" in catalog:
        record(catalog.raw_get("/Metadata"), "xmp")
    reader.close()
    _, trailer, size = _parse_xref_and_trailer(doc.pdf_bytes)
    if any(n <= 0 or n >= size for n in objects):
        raise ValueError("Original attachment outside the cross-reference table.")
    return objects, trailer, size


def _replace_layers(doc, changes, xmp, ts):
    """Publish new streams together, preserving the absence of optional XMP."""
    targets, trailer, size = _revision_targets(doc)
    header = f"<< /Type /Metadata /Subtype /XML /Length {len(xmp)} >>\nstream\n".encode("ascii")
    objects = {
        number: (header + xmp + b"\nendstream" if layer == "xmp" else _embedded_json_stream(changes[layer], ts))
        for number, layer in targets.items()
    }
    return _append_pdf_objects(doc.pdf_bytes, objects, trailer, size)


def _issue(doc, report, checkpoint_root, publisher):
    ts = _utc_now()
    evidence = {
        "format": "aidf-reissue-v1", "reference_sha256": report["reference_sha256"],
        "returned_sha256": report["file_sha256"], "previous_checkpoint_root": checkpoint_root,
        "previous_ledger_head": doc.ledger["head_hash"],
        "renderer": report["rendering"]["renderer"], "dpi": report["rendering"]["dpi"],
        "render_report_sha256": sha256_hex(canonical_json(report["rendering"])),
    }
    if "additional_reader" in report["rendering"]:
        evidence["reader_report_sha256"] = report["rendering"]["additional_reader"]["report_sha256"]
    semantic = {**doc.semantic, "reissue": evidence}
    immutable = {k: doc.raw_layers[k] for k in ("policy", "claims", "index")}
    immutable["semantic"] = _json_bytes(semantic)
    digest = sha256_hex(b"".join(immutable[k] for k in ("semantic", "policy", "claims", "index")))
    doc_id = "urn:aidf:sha256:" + digest
    provenance = _build_provenance(doc_id, semantic, immutable, publisher, ts,
                                   doc.provenance.get("sources"), doc.provenance.get("redaction_history"))
    ledger = append_edit_block(
        doc.ledger, provenance["merkle_root"], publisher.label, "human", "document.reissue",
        "Reissued reviewed original after reader rewrite",
        [{"op": "seal", "target": "document", "path": "/reissue", "after": evidence}],
        publisher, ts,
    )
    manifest = copy.deepcopy(doc.manifest)
    manifest.update(doc_id=doc_id, parent_doc_id=doc.manifest["doc_id"], created_at=ts)
    bridge = build_c2pa_manifest(doc_id, manifest["title"], provenance["merkle_root"],
                                 manifest.get("authors", []), ledger, provenance["signature"], ts)
    changes = {
        "semantic": immutable["semantic"], "provenance": _json_bytes(provenance),
        "ledger": _json_bytes(ledger), "c2pa": _json_bytes(bridge),
        "state": _json_bytes({**doc.state, "doc_id": doc_id}),
    }
    for name, data in changes.items():
        manifest["layers"][name].update(size_bytes=len(data), sha256=sha256_hex(data))
    changes["manifest"] = _json_bytes(manifest)
    xmp = build_xmp_metadata(manifest["title"], doc_id, provenance["merkle_root"],
                             provenance["signature"]["trust_tier"], report["rendering"]["reference_pages"],
                             aidf_version=manifest["aidf_version"],
                             ledger_height=ledger["height"],
                             manifest_name=layer_name("manifest", portable_names(manifest)))
    return _replace_layers(doc, changes, xmp, ts)


def reissue_resave(reference: Path, candidate: Path, output: Path, *, publisher: HybridKeyPair,
                   reviewed_sha256: str, trusted_keys: Any, approved_files: Path,
                   checkpoint_keys: Any, checkpoint_root: str, reader_report: Optional[Path] = None) -> dict:
    """Require the original publisher, exact human-reviewed digest and independent baseline approval."""
    from .attachment_compare import compare_attachments
    from .render_compare import render_comparison

    reference, candidate, output = Path(reference), Path(candidate), Path(output)
    if not reviewed_sha256 or not checkpoint_root:
        raise ValueError("Reissue requires the reviewed digest and independent checkpoint root.")
    if output.name != reference.name or output.exists() or output.is_symlink():
        raise ValueError("Use the original filename in a separate staging directory with no existing copy.")
    doc, publishers, report = _compare(reference, candidate, trusted_keys, approved_files,
                                       checkpoint_keys, checkpoint_root, reader_report, reviewed_sha256)
    if not report["eligible_for_reissue"]:
        raise ValueError("Reissue blocked. " + (", ".join(report["review_reasons"]) or "Already identical."))
    if key_fingerprint(publisher.public_bundle()) != report["reference_publisher"]:
        raise ValueError("Only the original trusted publisher can issue this revision.")
    issued = _issue(doc, report, checkpoint_root, publisher)
    if len(issued) > _LIMIT or not issued.startswith(doc.pdf_bytes):
        raise ValueError("Unexpected reissue size or source prefix.")
    final = load_container(issued)
    checks = verify_container(final, publishers)
    if (not checks["strict_valid"] or final.ledger["blocks"][:-1] != doc.ledger["blocks"]
            or final.state["events"] != doc.state["events"]
            or not compare_attachments(doc.pdf_bytes, issued, doc.raw_layers,
                                       candidate_layers=final.raw_layers)["match"]
            or not render_comparison(doc.pdf_bytes, issued)["match"]):
        raise ValueError("Post-signing verification failed. The output was withheld.")
    _write_new(output, issued)
    return {"status": "independent_review_required", "file_sha256": checks["file_sha256"],
            "doc_id": final.manifest["doc_id"], "ledger_head": final.ledger["head_hash"],
            "evidence": final.semantic["reissue"]}
