"""Visual-vs-semantic spoofing detector for AIDF containers.

Detects mismatches between what a human sees on the PDF's visual pages and what
an AI reads in `aidf/semantic.json` — e.g., visual page displays "$100" while
`semantic.json` claims "$10,000" (or injects hidden numbers/words).
"""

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
    """Compare PDF visual page text against `semantic.json` AST text and numbers."""
    if locked:
        return {
            "status": "skipped_locked",
            "consistent": True,
            "token_overlap": None,
            "semantic_only_numbers": [],
            "visual_only_numbers": [],
            "note": "Document is encrypted; visual-vs-semantic check runs after unlock.",
        }

    visual_pages = extract_text_from_pdf(pdf_bytes)
    visual_text = "\n".join(visual_pages)
    if not visual_text.strip():
        return {
            "status": "no_visual_text",
            "consistent": True,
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
        "status": status,
        "consistent": consistent,
        "token_overlap": round(overlap, 3),
        "semantic_only_numbers": sem_only_nums[:25],
        "visual_only_numbers": vis_only_nums[:25],
        "note": (
            "Visual page text and semantic AST align."
            if consistent
            else "Visual PDF text differs from semantic AST — inspect for edits, stale wrap, or spoofing."
        ),
    }
