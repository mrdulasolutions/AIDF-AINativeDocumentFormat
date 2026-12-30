"""Heuristic comparison of PDF text streams and structured data. No page rendering or OCR."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Set

from .pdf_engine import extract_text_from_pdf

_NUM_RE = re.compile(r"\$?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?[KMBkmb%]?")
_WORD_RE = re.compile(r"[a-z0-9]{3,}")


def _norm_num(tok: str) -> str:
    s = tok.replace(",", "").strip().lower()
    s = s.lstrip("$").rstrip("%kmb")
    if "." in s:
        s = s.rstrip("0").rstrip(".")
    return s


def _extract_tokens(text: str) -> Set[str]:
    return set(_WORD_RE.findall((text or "").lower()))


def _extract_numbers(text: str) -> Set[str]:
    out: Set[str] = set()
    for m in _NUM_RE.findall(text or ""):
        n = _norm_num(m)
        # Skip single trivial digits like page numbers 1-9
        if re.fullmatch(r"\d", n):
            continue
        out.add(n)
    return out


def check_visual_semantic_consistency(
    pdf_bytes: bytes,
    semantic: Dict[str, Any],
    *,
    locked: bool = False,
) -> Dict[str, Any]:
    """Return an advisory text comparison. None means no comparison was possible."""
    if locked:
        return {
            "method": "token_and_number_overlap",
            "status": "skipped_locked",
            "consistent": None,
            "token_overlap": None,
            "semantic_only_numbers": [],
            "visual_only_numbers": [],
            "note": "Document is encrypted; visual-vs-semantic check runs after unlock.",
        }

    visual_pages = extract_text_from_pdf(pdf_bytes)
    visual_text = "\n".join(visual_pages)
    if not visual_text.strip():
        return {
            "method": "token_and_number_overlap",
            "status": "no_visual_text",
            "consistent": None,
            "token_overlap": None,
            "semantic_only_numbers": [],
            "visual_only_numbers": [],
            "note": "No selectable visual PDF text found (likely scanned/image-only PDF).",
        }

    sem_parts: List[str] = []
    for n in semantic.get("nodes", []):
        if n.get("redacted"):
            continue
        if n.get("type") in ("document", "section"):
            continue
        sem_parts.append(str(n.get("text") or ""))
        tbl = n.get("table")
        if isinstance(tbl, dict):
            for col in tbl.get("columns") or []:
                sem_parts.append(str(col.get("label") or ""))
            for row in tbl.get("rows") or []:
                for v in row.values():
                    sem_parts.append(str(v))
    sem_text = "\n".join(sem_parts)

    v_words = _extract_tokens(visual_text)
    s_words = _extract_tokens(sem_text)
    overlap = len(s_words & v_words) / max(1, len(s_words)) if s_words else 1.0

    # Key spoofing signal: numbers appearing in semantic.json that do NOT exist visually!
    v_nums = _extract_numbers(visual_text)
    s_nums = _extract_numbers(sem_text)
    if not (s_words or s_nums) or not (v_words or v_nums):
        return {
            "method": "token_and_number_overlap",
            "status": "insufficient_text",
            "consistent": None,
            "token_overlap": None,
            "semantic_only_numbers": [],
            "visual_only_numbers": [],
            "note": "Too little comparable text for the overlap heuristic.",
        }
    sem_only_nums = sorted(s_nums - v_nums)
    vis_only_nums = sorted(v_nums - s_nums)

    # Allow minor rendering/formatting differences; flag meaningful drift
    if sem_only_nums and overlap < 0.85:
        status = "mismatch_high"
        consistent = False
    elif sem_only_nums and len(sem_only_nums) >= 3:
        status = "mismatch_medium"
        consistent = False
    elif overlap < 0.45 and len(s_words) >= 12:
        status = "mismatch_medium"
        consistent = False
    else:
        status = "consistent"
        consistent = True

    return {
        "method": "token_and_number_overlap",
        "status": status,
        "consistent": consistent,
        "token_overlap": round(overlap, 3),
        "semantic_only_numbers": sem_only_nums[:25],
        "visual_only_numbers": vis_only_nums[:25],
        "note": (
            "No large difference detected in extracted text. Rendered pages were not compared."
            if consistent
            else "Extracted text differs from structured data. Review the rendered PDF and its data."
        ),
    }
