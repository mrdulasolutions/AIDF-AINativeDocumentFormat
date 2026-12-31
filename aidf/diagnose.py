"""Local AIDF discovery and compatibility checks. Return counts and fixed status codes only."""
from __future__ import annotations

from contextlib import closing
import io
import math
import re

from . import attachment_compare as attachments
from .attachment_names import is_reserved, layer_name, portable_names
from .container import load_container, verify_container
from .pdf_engine import count_pdf_revisions, read_embedded_files, read_pdf_catalog_version, read_pdf_metadata
from .pdf_pages import physical_pages


_POLICY = ("allow_read", "allow_extract", "allow_rag_index", "allow_summarize",
           "allow_edit", "allow_train", "allow_external_egress", "allow_tool_trigger")


def _version(value):
    # Never reflect arbitrary metadata values into the report.
    return value if isinstance(value, str) and re.fullmatch(r"[0-9]{1,2}(?:\.[0-9]{1,3}){1,2}", value) else None


def _discover(report, labels):
    names = {name for name in labels if is_reserved(name)}
    if names:
        report["kind"] = "aidf"
        modes = {"portable" if name.startswith("aidf-") else "legacy" for name in names}
        report["attachments"]["naming"] = modes.pop() if len(modes) == 1 else "mixed"
    return names


def _independent(data, report):
    """Read active file specifications. Never use stale object or raw marker searches."""
    info = report["attachments"]
    try:
        from pypdf import PdfReader
        from pypdf.generic import ArrayObject, DictionaryObject
    except ImportError:
        info["reader"] = "core_only"
        report["warnings"].append("independent_reader_unavailable")
        return None
    info["reader"] = "pypdf"
    with closing(PdfReader(io.BytesIO(data), strict=True)) as reader:
        if reader.is_encrypted:
            raise ValueError("encrypted_pdf")
        root = reader.trailer["/Root"]
        if root.get("/Type") != "/Catalog":
            raise ValueError("invalid_catalog")
        report["xmp"]["present"] = "/Metadata" in root
        directory = root["/Names"] if "/Names" in root else {}
        tree = directory["/EmbeddedFiles"] if "/EmbeddedFiles" in directory else {}
        if "/Kids" in tree:
            raise ValueError("nested_name_tree")
        pairs = tree["/Names"] if "/Names" in tree else ArrayObject()
        refs = root["/AF"] if "/AF" in root else ArrayObject()
        if (not isinstance(pairs, ArrayObject) or len(pairs) % 2 or not isinstance(refs, ArrayObject)
                or max(len(pairs) // 2, len(refs)) > attachments._MAX_FILES):
            raise ValueError("invalid_catalog_counts")
        info.update(name_tree_count=len(pairs) // 2, af_count=len(refs))
        labels = [k for k in pairs[::2] if isinstance(k, str)]
        for ref in refs:
            spec = ref.get_object()
            if isinstance(spec, DictionaryObject):
                labels.extend(spec[k] for k in ("/F", "/UF") if k in spec and isinstance(spec[k], str))
        if not _discover(report, labels):
            return {}, {}
        # The bounded inventory validates /F, /UF, /EF, shared file-spec
        # references and attachment stream sizes before comparing digests.
        if not pairs or not refs:
            info["identity_match"] = False
            raise ValueError("incomplete_attachment_catalogs")
        try:
            named, associated = attachments._inventory(root)
        except attachments._Unsupported as exc:
            if str(exc) in {"filename_alias_conflict", "name_tree_conflict", "stream_alias_conflict",
                            "duplicate_or_conflicting_attachment", "unsorted_or_duplicate_name"}:
                info["identity_match"] = False
            raise
        views = tuple({name: record[0] for name, record in view.items() if is_reserved(name)}
                      for view in (named, associated))
        info["identity_match"] = views[0].keys() == views[1].keys()
        if not info["identity_match"]:
            report["errors"].append("aidf_catalogs_disagree")
        return views


def _quality(doc, report):
    chunks = doc.index["chunks"]
    dimension = doc.index["dimension"]
    if type(dimension) is not int or not 1 <= dimension <= 65536 or len(chunks) > 100_000:
        raise ValueError("index_limits")
    zero = invalid = 0
    for chunk in chunks:
        vector = chunk.get("vector")
        if (not isinstance(vector, list) or len(vector) != dimension
                or any(type(v) not in (int, float) or not math.isfinite(v) for v in vector)):
            invalid += 1
        elif not any(vector):
            zero += 1
    report["index"] = {
        "chunks": len(chunks), "dimension": dimension, "zero_vectors": zero, "invalid_vectors": invalid,
        "projection": "signed-feature-hash" if doc.index.get("embedding_model") == "aidf-hybrid-v2-256d"
        else "unclassified",
    }
    if zero:
        report["warnings"].append("zero_vectors")
    if invalid:
        report["errors"].append("invalid_vectors")

    count = short = split = characters = 0
    for node in doc.semantic["nodes"]:
        if node.get("type") not in ("paragraph", "list_item", "footnote"):
            continue
        text = node.get("text", "")
        characters += len(text)
        if characters > 1_000_000:
            raise ValueError("text_budget")
        words = re.findall(r"[^\W_]+", text)
        if not words:
            continue
        count += 1
        short += len(words) <= 2
        split += len(words) >= 6 and sum(len(w) == 1 and w.isalpha() for w in words) * 2 >= len(words)
    fragmented = bool(split or (count >= 6 and short * 3 >= count * 2))
    report["text"] = {"blocks": count, "short_blocks": short, "split_letter_blocks": split,
                      "possibly_fragmented": fragmented}
    if fragmented:
        report["warnings"].append("possibly_fragmented_text")


def _check_layers(doc, views, core_names, meta, report):
    info = report["attachments"]
    portable = portable_names(doc.manifest)
    expected = attachments._expected(doc.raw_layers)
    info["loaded_layers"] = len(expected)
    if views is not None:
        info["layer_digests_match"] = all(view == expected for view in views)
        if not info["layer_digests_match"]:
            report["errors"].append("layer_bytes_or_membership")
    elif core_names != expected.keys():
        report["errors"].append("layer_membership")
    layers = doc.manifest["layers"]
    if (info["naming"] != ("portable" if portable else "legacy")
            or set(layers) != set(doc.raw_layers) - {"manifest"}
            or any(layers[key].get("path") != layer_name(key, portable) for key in layers)):
        report["errors"].append("layer_paths_disagree")
    if not portable:
        report["warnings"].append("legacy_path_names")
    if report["catalog_version"] and report["catalog_version"] != report["header_version"]:
        report["warnings"].append("catalog_version_differs_from_header")
    report["manifest_pages"] = len(doc.manifest["pages"])
    if report["manifest_pages"] != report["page_count"]:
        report["warnings"].append("manifest_page_count_mismatch")
    xmp = report["xmp"]
    if (not xmp["aidf_version"] or not xmp["format_tag"] or not xmp["format_name_tag"]
            or not xmp["pdf_format"] or not meta.get("manifest")):
        report["warnings"].append("incomplete_xmp_discovery")
    for field, value, name in (
        ("manifest", layer_name("manifest", portable), "manifest"),
        ("docId", doc.manifest["doc_id"], "document_id"),
        ("merkleRoot", doc.provenance["merkle_root"], "merkle_root"),
        ("pageCount", str(report["page_count"]), "page_count"),
    ):
        xmp[name + "_match"] = meta[field] == value if field in meta else None
        if xmp[name + "_match"] is False:
            report["warnings"].append("xmp_" + name + "_mismatch")
    report["locked"] = bool(doc.manifest.get("locked") or "lock" in doc.raw_layers)
    caps = doc.policy.get("capabilities", {})
    report["policy"] = {key: caps.get(key) is True for key in _POLICY}
    report["c2pa"]["bridge_present"] = "c2pa" in doc.manifest["layers"]
    if report["locked"]:
        report["warnings"].append("unlock_required")
    else:
        _quality(doc, report)
        if any(not report["policy"][key] for key in _POLICY[:4]):
            report["warnings"].append("policy_limits_access")

    checks = verify_container(doc)
    report["integrity"] = {
        "scope": checks["scope"], "intact": checks["intact"] is True,
        "trusted_signer": None, "signer_status": "not_checked",
    }
    if not checks["intact"]:
        report["errors"].append("integrity_failed")


def diagnose(data: bytes) -> dict:
    """Inspect a local snapshot. A successful result is not a trust decision."""
    report = {
        "ok": False, "kind": "unknown", "header_version": None, "catalog_version": None,
        "page_count": None, "manifest_pages": None, "revisions": None,
        "xmp": {"present": None, "aidf_version": None, "format_tag": False},
        "attachments": {"reader": None, "naming": None, "name_tree_count": None, "af_count": None,
                        "identity_match": None, "layer_digests_match": None, "loaded_layers": None},
        "locked": None, "policy": None, "index": None, "text": None, "integrity": None,
        "c2pa": {"bridge_present": False, "credential_validation": "not_checked"},
        "warnings": [], "errors": [],
    }
    if not isinstance(data, bytes) or not 0 < len(data) <= attachments._MAX_PDF:
        report["errors"].append("pdf_size_limit")
        return report
    header = re.match(rb"%PDF-([0-9]\.[0-9])(?:\s|$)", data)
    if not header:
        report["errors"].append("invalid_pdf_header")
        return report
    report["header_version"] = header[1].decode("ascii")
    report["revisions"] = count_pdf_revisions(data)
    failure = "unreadable_pdf"
    try:
        report["catalog_version"] = _version(read_pdf_catalog_version(data))
        report["page_count"] = len(physical_pages(data))
        report["kind"] = "pdf"
        failure = "invalid_or_unsupported_attachment_catalogs"
        views = _independent(data, report)
        core_names = _discover(report, read_embedded_files(data)) if views is None else None
        failure = "unreadable_metadata"
        meta = read_pdf_metadata(data)
        if meta:
            report["xmp"]["present"] = True
        report["xmp"].update(aidf_version=_version(meta.get("version")), format_tag=meta.get("format") == "AIDF",
                             format_name_tag=meta.get("formatName") == "AI Native Document Format",
                             pdf_format=meta.get("dc:format") == "application/pdf")
        if report["kind"] == "pdf":
            report["warnings"].append("no_aidf_layers")
            return report
        failure = "unreadable_aidf_layers"
        doc = load_container(data)
        failure = "invalid_aidf_layers"
        _check_layers(doc, views, core_names, meta, report)
        report["ok"] = not report["errors"]
    except Exception:
        # Parser errors can contain filenames, decoded PDF strings, or document content.
        report["errors"].append(failure)
    return report


def format_diagnosis(report: dict) -> str:
    """Explain the result without printing the document or attachment names."""
    info, xmp = report["attachments"], report["xmp"]

    def status(value):
        return "not checked" if value is None else ("yes" if value else "no")

    def count(value):
        return "unknown" if value is None else str(value)

    lines = [
        "AIDF layers readable" if report["ok"] else "AIDF discovery incomplete",
        f"PDF header {report['header_version'] or 'unknown'} | Active catalog /Version "
        f"{report['catalog_version'] or 'absent or unavailable'}",
        f"Physical pages {count(report['page_count'])} | Manifest pages {count(report['manifest_pages'])} | "
        f"Revision markers {count(report['revisions'])}",
        f"XMP AIDF version {xmp['aidf_version'] or 'not found'} | Format tag {status(xmp['format_tag'])} | "
        f"Manifest tag matches {status(xmp.get('manifest_match'))}",
        f"Attachment reader {info['reader'] or 'unavailable'} | Naming {info['naming'] or 'unknown'}",
        f"Name tree {count(info['name_tree_count'])} | /AF {count(info['af_count'])} | "
        f"AIDF file specifications agree {status(info['identity_match'])}",
        f"Loaded layers {count(info['loaded_layers'])} | Independent layer digests agree {status(info['layer_digests_match'])}",
    ]
    if "no_aidf_layers" in report["warnings"]:
        lines.append("Ordinary PDF. Request the original AIDF export or convert a reviewed copy.")
    if info["reader"] == "core_only":
        lines.append("Install aidf[pdf] to check both attachment catalogs independently.")
    if info["naming"] == "legacy":
        lines.append("Some readers flatten attachment paths. Try a portable export on a separate copy.")
    if "pdf_size_limit" in report["errors"]:
        lines.append("Diagnosis requires a nonempty PDF of at most 64 MiB.")
    if report["integrity"]:
        lines.append(f"Integrity ({report['integrity']['scope']}) {status(report['integrity']['intact'])} | "
                     "Signer identity unverified. Use verify with independently trusted keys.")
        lines.append(f"Locked {status(report['locked'])} | Read {status(report['policy']['allow_read'])} | "
                     f"Extract {status(report['policy']['allow_extract'])} | Search {status(report['policy']['allow_rag_index'])}")
        lines.append(f"C2PA JSON bridge {status(report['c2pa']['bridge_present'])} | Content Credentials not checked")
    if report["index"]:
        idx = report["index"]
        lines.append(f"Index {idx['projection']} | Chunks {idx['chunks']} | Zero vectors {idx['zero_vectors']} | "
                     f"Possible fragmented text {status((report['text'] or {}).get('possibly_fragmented'))}")
    for level in ("errors", "warnings"):
        if report[level]:
            lines.append(level.capitalize() + "  " + ", ".join(report[level]))
    return "\n".join(lines)
