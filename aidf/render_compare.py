"""Bounded local comparison of PDFium page rasters, geometry and extracted text.

The result describes one renderer with its available fonts, at one scale. A
match does not establish PDF equivalence or cover actions and attachments.
Run the native parser in an isolated worker with external time and memory limits.
"""

from __future__ import annotations

import hashlib
import math
from contextlib import closing
from dataclasses import dataclass
from itertools import zip_longest

from .layout import _PDFIUM_LOCK


_DPI = 144
_SCALE = _DPI / 72
_MAX_BYTES = 100 * 1024 * 1024  # per input
_MAX_PAGES = 300  # per input
_MAX_EDGE = 16_384
_MAX_PAGE_PIXELS = 16_000_000
_MAX_TOTAL_PIXELS = 512_000_000  # across both inputs
_MAX_CHARACTERS = 1_000_000
_MAX_ANNOTATIONS = 10_000
_GEOMETRY = ("width_pt", "height_pt", "rotation", "page_box", "media_box", "crop_box")


@dataclass
class _Budget:
    pixels: int = 0
    characters: int = 0
    annotations: int = 0


def _box(coords):
    if not all(math.isfinite(v) for v in coords) or coords[0] >= coords[2] or coords[1] >= coords[3]:
        raise ValueError("Invalid PDF page box.")
    return list(coords)


def _fingerprint(page, pdfium, budget):
    w, h = page.get_size()
    if not all(math.isfinite(v) and 0 < v <= _MAX_EDGE / _SCALE for v in (w, h)):
        raise ValueError("Invalid or oversized PDF page dimensions.")
    width, height = math.ceil(w * _SCALE), math.ceil(h * _SCALE)
    pixels = width * height
    budget.pixels += pixels
    if pixels > _MAX_PAGE_PIXELS or budget.pixels > _MAX_TOTAL_PIXELS:
        raise ValueError("PDF comparison pixel limit exceeded.")
    annotations = pdfium.raw.FPDFPage_GetAnnotCount(page)
    budget.annotations += annotations
    if annotations < 0 or budget.annotations > _MAX_ANNOTATIONS:
        raise ValueError("Invalid or excessive PDF annotation count.")
    side = {
        "width": width, "height": height, "width_pt": w, "height_pt": h,
        "rotation": page.get_rotation(), "page_box": _box(page.get_bbox()),
        "media_box": _box(page.get_mediabox()), "crop_box": _box(page.get_cropbox()),
    }
    # Use the full text range, including non-painting text. Whitespace, case
    # and line endings are significant. A blank page has a valid empty digest.
    with closing(page.get_textpage()) as textpage:
        count = textpage.count_chars()
        if count < 0 or budget.characters + count > _MAX_CHARACTERS:
            raise ValueError("PDF comparison character limit exceeded.")
        text = textpage.get_text_range(0, count, errors="strict") if count else ""
        budget.characters += max(count, len(text))
        if budget.characters > _MAX_CHARACTERS:
            raise ValueError("PDF comparison character limit exceeded.")
        side["characters"] = count
        side["text_sha256"] = hashlib.sha256(text.encode("utf-8")).hexdigest()

    # Native BGRA rows are tightly packed. Include annotation appearances
    # and form widgets, and close each raster before rendering the next page.
    with closing(page.render(
        scale=_SCALE, draw_annots=True, may_draw_forms=True, limit_image_cache=True,
        force_bitmap_format=pdfium.raw.FPDFBitmap_BGRA, fill_color=(255, 255, 255, 255),
    )) as bitmap:
        if (bitmap.width, bitmap.height, bitmap.stride) != (width, height, width * 4):
            raise ValueError("Unexpected PDFium bitmap dimensions.")
        side["pixel_sha256"] = hashlib.sha256(bitmap.buffer).hexdigest()
    return side


def _document(data, pdfium, budget):
    pages = []
    with pdfium.PdfDocument(data) as doc:
        form_type = doc.get_formtype()
        if form_type == pdfium.raw.FORMTYPE_ACRO_FORM:
            # Supply no JavaScript platform or external callbacks.
            doc.init_forms(config=pdfium.raw.FPDF_FORMFILLINFO(version=2))
        elif form_type != pdfium.raw.FORMTYPE_NONE:
            raise ValueError("Unsupported PDF form type. Review the document manually.")
        if not 1 <= len(doc) <= _MAX_PAGES:
            raise ValueError(f"PDF comparison requires 1 to {_MAX_PAGES} pages per file.")
        for i in range(len(doc)):
            with closing(doc[i]) as page:
                pages.append(_fingerprint(page, pdfium, budget))
    return pages


def render_comparison(reference: bytes, candidate: bytes) -> dict:
    """Compare two PDF snapshots without returning page text or retaining pixels.

    Each missing page is reported as a mismatch. Failed or over-budget
    comparisons raise an exception so callers can put the input on review hold.
    """
    for data in (reference, candidate):
        if not isinstance(data, bytes) or not 0 < len(data) <= _MAX_BYTES:
            raise ValueError("Expected nonempty PDF bytes, at most 100 MiB per input.")
    try:
        import pypdfium2 as pdfium
    except ImportError as exc:
        raise RuntimeError("Render comparison requires the optional aidf[layout] dependencies.") from exc

    budget = _Budget()
    try:
        with _PDFIUM_LOCK:
            original = _document(reference, pdfium, budget)
            current = _document(candidate, pdfium, budget)
    except pdfium.PdfiumError as exc:
        raise ValueError("PDFium could not compare these PDFs.") from exc

    pages = []
    for number, (left, right) in enumerate(zip_longest(original, current), 1):
        both = left is not None and right is not None
        geometry = both and all(left[k] == right[k] for k in _GEOMETRY)
        pixels = both and all(left[k] == right[k] for k in ("width", "height", "pixel_sha256"))
        text = both and all(left[k] == right[k] for k in ("characters", "text_sha256"))
        pages.append({
            "page": number, "reference": left, "candidate": right,
            "geometry_match": geometry, "pixel_match": pixels, "text_match": text,
            "match": geometry and pixels and text,
        })
    different = [p["page"] for p in pages if not p["match"]]
    return {
        "renderer": f"PDFium {pdfium.PDFIUM_INFO} (pypdfium2 {pdfium.PYPDFIUM_INFO})",
        "dpi": _DPI, "reference_pages": len(original), "candidate_pages": len(current),
        "pages": pages, "different_pages": different, "match": not different,
        "pixel_match": all(p["pixel_match"] for p in pages),
        "geometry_match": all(p["geometry_match"] for p in pages),
        "text_match": all(p["text_match"] for p in pages),
    }
