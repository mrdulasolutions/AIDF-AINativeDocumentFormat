"""PDF marker diagnostics and a derived JSON bridge for C2PA fields."""

from __future__ import annotations

import subprocess
from pathlib import Path
from xml.etree import ElementTree
from typing import Any, Dict, List


def c2pa_bridge_metadata() -> Dict[str, Any]:
    """Describe only the AIDF attachment, irrespective of credentials elsewhere in the PDF."""
    return {
        "manifest_version": "aidf-c2pa-bridge-v1",
        "kind": "aidf_json_bridge",
        "claim_generator": "AIDF JSON bridge",
        "c2pa_status": "bridge_only",
        "c2pa_conformance": "not_validated",
        "is_c2pa_credential": False,
        "notice": (
            "This AIDF JSON bridge provides no signed C2PA Content Credential and makes no claim "
            "of verified C2PA conformance. Inspect the PDF separately for embedded credentials."
        ),
    }


def build_c2pa_manifest(
    doc_id: str,
    title: str,
    merkle_root: str,
    authors: List[str],
    ledger: Dict[str, Any],
    sig_obj: Dict[str, Any],
    created_at: str,
) -> Dict[str, Any]:
    """Map AIDF fields to JSON for export. This creates no signed C2PA credential."""
    actions = []
    for blk in ledger.get("blocks", []):
        c2pa_action = "c2pa.created" if blk["index"] == 0 else "c2pa.edited"
        if "redact" in blk.get("action", ""):
            c2pa_action = "c2pa.redacted"
        # An actor's role does not establish how the document's media were produced.
        actions.append({
            "action": c2pa_action,
            "when": blk["timestamp"],
            "softwareAgent": blk["actor"].get("model") or blk["actor"].get("name"),
            "parameters": {
                "aidf_block_index": blk["index"],
                "aidf_block_hash": blk["block_hash"],
                "aidf_actor_kind": blk["actor"].get("kind"),
                "description": blk["reason"],
            },
        })

    return {
        **c2pa_bridge_metadata(),
        "instance_id": f"xmp:iid:{doc_id.split(':')[-1][:32]}",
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
            "scope": "aidf_document_id_and_merkle_root",
            "scheme": sig_obj.get("scheme"),
            "classical_alg": sig_obj.get("algorithm"),
            "pq_alg": sig_obj.get("post_quantum", {}).get("algorithm"),
            "pq_standard": sig_obj.get("post_quantum", {}).get("standard"),
            "issuer": sig_obj.get("signer"),
            "time": sig_obj.get("signed_at"),
        },
    }


def validate_pdfa4f(pdf_bytes: bytes, xmp: Dict[str, str], manifest: Dict[str, Any]) -> Dict[str, Any]:
    """Legacy API for a byte-marker preflight. Only an external validator tests conformance."""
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

    # Report declarations separately. They are neither evidence nor a preflight target.
    declared = xmp.get("pdfaid:part") == "4" and xmp.get("pdfaid:conformance") == "F"

    # 4. Trailer /ID
    add("pdfa4f.trailer_id", b"/ID [<" in pdf_bytes, "Trailer contains mandatory permanent/changing /ID array")

    # 5. AIDF v0.2 layers & C2PA bridge
    layers = manifest.get("layers", {})
    add("aidf.pq_layers", "ledger" in layers and "c2pa" in layers, "Manifest lists a ledger and C2PA bridge")

    # 6. Informational notice on full font embedding / ICC profile
    add(
        "pdfa4f.font_icc_note",
        False,
        "Font embedding and color profiles require independent validation.",
        level="advisory",
    )

    req_fails = [c for c in checks if c["status"] == "FAIL"]
    return {
        "profile": "AIDF PDF marker preflight",
        "conformance": "not_validated",
        "declares_pdfa4f": declared,
        "ready": False,
        "markers_ok": not req_fails,
        "passed": sum(1 for c in checks if c["status"] == "PASS"),
        "warnings": sum(1 for c in checks if c["status"] == "WARN"),
        "failed": len(req_fails),
        "checks": checks,
    }


def verapdf_report(path: Path) -> Dict[str, Any]:
    """Read the single-file PDF/A-4f verdict, including veraPDF's noncompliance exit."""
    proc = subprocess.run(
        ["verapdf", "--format", "xml", "--flavour", "4f", str(path.resolve())],
        capture_output=True, timeout=90, check=False,
    )
    if proc.returncode not in (0, 1):
        raise ValueError(f"veraPDF did not complete (exit {proc.returncode})")
    try:
        root = ElementTree.fromstring(proc.stdout)
    except ElementTree.ParseError as exc:
        raise ValueError("Invalid veraPDF XML report") from exc
    reports = root.findall(".//validationReport")
    if (len(reports) != 1 or not reports[0].get("profileName", "").startswith("PDF/A-4f ")
            or reports[0].get("isCompliant") not in {"true", "false"}):
        raise ValueError("Expected one PDF/A-4f validation result from veraPDF")
    report = reports[0]
    compliant = report.get("isCompliant") == "true"
    if report.get("jobEndStatus", "normal") != "normal" or (compliant and proc.returncode):
        raise ValueError("Inconsistent veraPDF job status")
    details = report.find("details")
    return {
        "validator": "veraPDF", "profile": "PDF/A-4f", "compliant": compliant,
        "failed_rules": int(details.get("failedRules", "0")) if details is not None else None,
        "failures": [
            {"clause": rule.get("clause"), "test": rule.get("testNumber"),
             "description": rule.findtext("description")}
            for rule in report.findall("./details/rule[@status='failed']")
        ],
    }


def validate_with_verapdf(path: Path) -> bool:
    return verapdf_report(path)["compliant"]


def inspect_content_credentials(path: Path) -> Dict[str, Any]:
    """Inspect embedded C2PA credentials using the optional SDK and no remote fetches."""
    try:
        import c2pa
    except ImportError as exc:
        raise RuntimeError("Install aidf[credentials] for C2PA verification.") from exc
    if "application/pdf" not in c2pa.Reader.get_supported_mime_types():
        raise RuntimeError("The installed C2PA SDK lacks PDF support.")
    options = {"verify": {"verify_after_reading": True, "verify_trust": True,
                          "remote_manifest_fetch": False, "ocsp_fetch": False}}
    # A stream avoids implicitly accepting an adjacent sidecar.
    try:
        with c2pa.Settings.from_dict(options) as settings, c2pa.Context(settings) as context:
            with path.open("rb") as stream, c2pa.Reader("application/pdf", stream, context=context) as reader:
                state = reader.get_validation_state()
                if state not in ("Invalid", "Valid", "Trusted"):
                    raise ValueError("C2PA validator returned no recognized validation state.")
                embedded = reader.is_embedded()
                return {"validator": "c2pa-python", "state": state, "embedded": embedded,
                        "trusted": embedded and state == "Trusted"}
    except c2pa.C2paError.ManifestNotFound:
        return {"validator": "c2pa-python", "state": "absent", "embedded": False, "trusted": False}
    except c2pa.C2paError as exc:
        raise ValueError("C2PA validation could not complete.") from exc
