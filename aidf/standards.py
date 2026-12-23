"""PDF/A-4f conformance checks & C2PA v2 Content Credentials interop bridge."""

from __future__ import annotations

import re
from typing import Any, Dict, List


def build_c2pa_manifest(
    doc_id: str,
    title: str,
    merkle_root: str,
    authors: List[str],
    ledger: Dict[str, Any],
    sig_obj: Dict[str, Any],
    created_at: str,
) -> Dict[str, Any]:
    """Build a C2PA-compatible Content Credentials manifest mapped from AIDF provenance & ledger."""
    actions = []
    for blk in ledger.get("blocks", []):
        c2pa_action = "c2pa.created" if blk["index"] == 0 else "c2pa.edited"
        if "redact" in blk.get("action", ""):
            c2pa_action = "c2pa.redacted"
        actions.append({
            "action": c2pa_action,
            "when": blk["timestamp"],
            "softwareAgent": blk["actor"].get("model") or blk["actor"].get("name"),
            "digitalSourceType": (
                "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"
                if blk["actor"].get("kind") == "agent"
                else "http://cv.iptc.org/newscodes/digitalsourcetype/compositeWithTrainedAlgorithmicMedia"
            ),
            "parameters": {
                "aidf_block_index": blk["index"],
                "aidf_block_hash": blk["block_hash"],
                "aidf_actor_kind": blk["actor"].get("kind"),
                "description": blk["reason"],
            },
        })

    return {
        "manifest_version": "c2pa-v2.1-aidf-bridge",
        "instance_id": f"xmp:iid:{doc_id.split(':')[-1][:32]}",
        "claim_generator": "AIDF Reference Engine v0.2.0 (PQ-Hybrid)",
        "title": title,
        "format": "application/pdf",
        "created_at": created_at,
        "assertions": [
            {
                "label": "c2pa.actions",
                "data": {"actions": actions},
            },
            {
                "label": "c2pa.hash.data",
                "data": {
                    "alg": "sha256",
                    "hash": merkle_root,
                    "name": "AIDF immutable core Merkle root",
                },
            },
            {
                "label": "stds.schema-org.CreativeWork",
                "data": {
                    "@context": "https://schema.org",
                    "@type": "CreativeWork",
                    "name": title,
                    "author": [{"@type": "Organization", "name": a} for a in authors],
                    "dateCreated": created_at,
                },
            },
        ],
        "signature_info": {
            "scheme": sig_obj.get("scheme"),
            "classical_alg": sig_obj.get("algorithm"),
            "pq_alg": sig_obj.get("post_quantum", {}).get("algorithm"),
            "pq_standard": sig_obj.get("post_quantum", {}).get("standard"),
            "issuer": sig_obj.get("signer"),
            "time": sig_obj.get("signed_at"),
        },
    }


def validate_pdfa4f(pdf_bytes: bytes, xmp: Dict[str, str], manifest: Dict[str, Any]) -> Dict[str, Any]:
    """Validate key PDF/A-4f (ISO 19005-4) + PDF 2.0 /AF interoperability requirements."""
    checks: List[Dict[str, Any]] = []

    def add(check_id: str, ok: bool, detail: str, level: str = "required") -> None:
        checks.append({"id": check_id, "level": level, "status": "PASS" if ok else ("FAIL" if level == "required" else "WARN"), "detail": detail})

    # 1. Header & binary comment
    add("pdf.header", pdf_bytes.startswith((b"%PDF-1.7", b"%PDF-2.0")), "Valid PDF 1.7/2.0 header present")
    add("pdf.binary_marker", b"\n%\xe2\xe3\xcf\xd3\n" in pdf_bytes[:64], "4-byte high-bit binary comment present")

    # 2. Catalog /Version /2.0 & /AF
    add("pdf2.version", b"/Version /2.0" in pdf_bytes, "Catalog declares /Version /2.0")
    add("pdfa4f.af_array", b"/AF [" in pdf_bytes, "Catalog exposes /AF Associated Files array")
    add("pdfa4f.af_rel", b"/AFRelationship /Data" in pdf_bytes and b"/AFRelationship /Supplement" in pdf_bytes, "Embedded files declare explicit /AFRelationship entries")
    add("pdfa4f.ef_params", b"/CheckSum <" in pdf_bytes and b"/Size " in pdf_bytes, "Embedded files include /Params /Size and /CheckSum")

    # 3. XMP pdfaid:part=4 / pdfaid:conformance=F
    add("pdfa4f.xmp_part4", bool(re.search(rb"<pdfaid:part>4</pdfaid:part>", pdf_bytes)), "XMP packet declares pdfaid:part = 4")
    add("pdfa4f.xmp_conf_f", bool(re.search(rb"<pdfaid:conformance>F</pdfaid:conformance>", pdf_bytes)), "XMP packet declares pdfaid:conformance = F")
    add("pdfa4f.xmp_rev2020", bool(re.search(rb"<pdfaid:rev>2020</pdfaid:rev>", pdf_bytes)), "XMP packet declares pdfaid:rev = 2020")

    # 4. Trailer /ID
    add("pdfa4f.trailer_id", b"/ID [<" in pdf_bytes, "Trailer contains mandatory permanent/changing /ID array")

    # 5. AIDF v0.2 layers & C2PA bridge
    layers = manifest.get("layers", {})
    add("aidf.pq_layers", "ledger" in layers and "c2pa" in layers, "Container embeds blockchain ledger.json and c2pa.json")

    # 6. Informational notice on full font embedding / ICC profile
    add(
        "pdfa4f.font_icc_note",
        False,
        "Reference prototype uses universal Type1 Helvetica/Courier without embedded ICC OutputIntent (add embedded TTF/ICC in production PDF/A-4f exporter).",
        level="advisory",
    )

    req_fails = [c for c in checks if c["status"] == "FAIL"]
    return {
        "profile": "PDF/A-4f (ISO 19005-4) + AIDF v0.2",
        "ready": len(req_fails) == 0,
        "passed": sum(1 for c in checks if c["status"] == "PASS"),
        "warnings": sum(1 for c in checks if c["status"] == "WARN"),
        "failed": len(req_fails),
        "checks": checks,
    }
