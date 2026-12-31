"""Optional local PDFium text regions and page-selective Tesseract OCR."""
from __future__ import annotations

import math
import os
import re
import threading
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Tuple


# PDFium is process-global and does not permit simultaneous calls from threads.
_PDFIUM_LOCK = threading.Lock()
_MAX_PAGES = 300
_MAX_CHARACTERS = 500_000
_MAX_REGIONS = 20_000
_MAX_OCR_PAGES = 50
_MAX_PIXELS = 16_000_000
_SCALE = 3  # 216 dpi for an ordinary 72 unit-per-inch PDF


def _box(x1: float, y1: float, x2: float, y2: float) -> List[float]:
    if not all(math.isfinite(v) for v in (x1, y1, x2, y2)):
        raise ValueError("Non-finite PDF coordinates.")
    return [round(v, 3) for v in (min(x1, x2), min(y1, y2), max(x1, x2), max(y1, y2))]


def _line_regions(text_page, limit, char_limit):
    """Keep PDFium's spaces and line breaks, independently of drawing operations."""
    size = text_page.count_chars()
    if not 0 <= size <= char_limit:
        raise ValueError("PDF layout character limit exceeded.")
    if not size:
        return []
    text = text_page.get_text_range(0, size)
    regions = []

    def emit(value, bounds):
        nonlocal char_limit
        value = value.strip()
        if not value:
            return
        if len(regions) >= limit:
            raise ValueError("PDF layout region limit exceeded.")
        char_limit -= len(value)
        if char_limit < 0:
            raise ValueError("PDF layout character limit exceeded.")
        regions.append({"text": value, "source_bbox": bounds, "source_method": "pdfium"})

    if len(text) != size:
        # Some Unicode mappings have more than one code point per PDF character.
        # In that case a Python string offset is not a reliable glyph index.
        count = text_page.count_rects()
        if not 0 <= count <= limit:
            raise ValueError("PDF layout region limit exceeded.")
        for i in range(count):
            rect = text_page.get_rect(i)
            emit(text_page.get_text_bounded(*rect), _box(*rect))
        return regions

    # A PDF text rectangle can be a single glyph. Read the full range once,
    # then split lines only across large gaps (columns or table cells).
    for line in re.finditer(r"[^\r\n\t\f]+", text):
        start = line.start()
        bounds = previous = None
        for i in range(start, line.end()):
            if text[i].isspace():
                continue
            box = _box(*text_page.get_charbox(i))
            if previous is not None:
                gap = max(box[0] - previous[2], previous[0] - box[2])
                height = max(1, previous[3] - previous[1], box[3] - box[1])
                if gap > 1.5 * height:
                    emit(text[start:i], bounds)
                    start, bounds = i, None
            if bounds is None:
                bounds = box
            else:
                bounds = [min(bounds[0], box[0]), min(bounds[1], box[1]),
                          max(bounds[2], box[2]), max(bounds[3], box[3])]
            previous = box
        if bounds is not None:
            emit(text[start:line.end()], bounds)
    return regions


def _native_regions(page: Any, remaining_regions: int, remaining_chars: int) -> List[Dict[str, Any]]:
    with closing(page.get_textpage()) as text_page:
        return _line_regions(text_page, remaining_regions, remaining_chars)


def _open_ocr(language: str):
    if not re.fullmatch(r"[A-Za-z0-9_]+(?:\+[A-Za-z0-9_]+)*", language):
        raise ValueError("Use a Tesseract language code such as eng or eng+fra.")
    try:
        import tesserocr
        import PIL.Image  # noqa: F401 - required by PdfBitmap.to_pil()
    except ImportError as exc:
        raise RuntimeError("OCR requires the optional aidf[ocr] dependencies.") from exc
    prefix = os.environ.get("TESSDATA_PREFIX")
    if not prefix or not all((Path(prefix) / f"{lang}.traineddata").is_file() for lang in language.split("+")):
        raise RuntimeError(f"Set TESSDATA_PREFIX to a directory with trained data for {language}.")
    return tesserocr.PyTessBaseAPI(path=prefix, lang=language)


def _ocr_regions(page: Any, engine: Any) -> List[Dict[str, Any]]:
    import tesserocr

    width, height = page.get_size()
    if (not all(math.isfinite(d) and d > 0 for d in (width, height))
            or math.ceil(width * _SCALE) * math.ceil(height * _SCALE) > _MAX_PIXELS):
        raise ValueError("PDF page exceeds OCR render limits.")
    with closing(page.render(scale=_SCALE, grayscale=True)) as bitmap:
        coordinates = bitmap.get_posconv(page)
        with bitmap.to_pil() as image:
            engine.SetImage(image)
            if not engine.Recognize(timeout=30_000):
                raise RuntimeError("Tesseract recognition failed or timed out.")
            if not engine.GetUTF8Text().strip():
                return []
            regions = []
            level = tesserocr.RIL.TEXTLINE
            for line in tesserocr.iterate_level(engine.GetIterator(), level):
                text = line.GetUTF8Text(level).strip()
                if not text:
                    continue
                left, top, right, bottom = line.BoundingBox(level)
                # PDFium converts through the actual render transform, including rotation.
                box = _box(*coordinates.to_page(left, top), *coordinates.to_page(right, bottom))
                regions.append({
                    "text": text, "source_bbox": box, "source_method": "tesseract",
                    "ocr_confidence": round(line.Confidence(level), 2),
                })
            return regions


def extract_layout(
    data: bytes, *, ocr: bool = False, ocr_language: str = "eng",
) -> Tuple[List[List[Dict[str, Any]]], Dict[str, Any]]:
    """Preserve every page slot, including pages on which no text was found."""
    try:
        import pypdfium2 as pdfium
    except ImportError as exc:
        raise RuntimeError("Layout extraction requires the optional aidf[layout] dependencies.") from exc
    if len(data) > 64 * 1024 * 1024:
        raise ValueError("PDF layout input exceeds 64 MiB.")
    pages = []
    missing, attempted, mixed = [], [], []
    chars = regions = 0
    # Initialize explicitly even on text-only documents so a missing OCR model
    # cannot silently pass a deployment smoke test.
    engine = _open_ocr(ocr_language) if ocr else None
    try:
        with _PDFIUM_LOCK, pdfium.PdfDocument(data) as doc:
            if not 1 <= len(doc) <= _MAX_PAGES:
                raise ValueError(f"Layout extraction requires 1 to {_MAX_PAGES} PDF pages.")
            for index in range(len(doc)):
                with closing(doc[index]) as page:
                    blocks = _native_regions(page, _MAX_REGIONS - regions, _MAX_CHARACTERS - chars)
                    # Text may be only a header over a scanned page. Report this
                    # risk without duplicating native text via full-page OCR.
                    if blocks and next(page.get_objects(filter=[pdfium.raw.FPDF_PAGEOBJ_IMAGE]), None) is not None:
                        mixed.append(index + 1)
                    if not blocks and engine is not None:
                        if len(attempted) >= _MAX_OCR_PAGES:
                            raise ValueError("PDF exceeds OCR page limit.")
                        attempted.append(index + 1)
                        blocks = _ocr_regions(page, engine)
                    if not blocks:
                        missing.append(index + 1)
                    chars += sum(len(block["text"]) for block in blocks)
                    regions += len(blocks)
                    if chars > _MAX_CHARACTERS or regions > _MAX_REGIONS:
                        raise ValueError("PDF layout text or region budget exceeded.")
                    pages.append(blocks)
    except pdfium.PdfiumError as exc:
        raise ValueError(f"PDFium could not process this PDF: {exc}") from exc
    finally:
        if engine is not None:
            engine.End()

    summary = {
        "method": "pdfium_layout",
        "status": "no_text" if not regions else ("partial" if missing else "complete"),
        "page_count": len(pages),
        "pages_without_text": missing,
        "ocr_pages": attempted,
        "mixed_content_pages": mixed,
        "region_count": regions,
    }
    if ocr:
        summary["ocr_language"] = ocr_language
    return pages, summary
