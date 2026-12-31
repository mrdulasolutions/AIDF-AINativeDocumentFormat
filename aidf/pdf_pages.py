"""Read physical pages in active page-tree order, independently of the data layout."""
from __future__ import annotations

import io
import math
import re
from dataclasses import dataclass
from typing import Tuple

from .pdf_engine import _parse_xref_and_trailer_full, _read_obj_bytes

_MAX_PAGES = 10000
_REF = rb"(\d+)\s+\d+\s+R\b"


@dataclass(frozen=True)
class Page:
    width: float
    height: float
    contents: Tuple[int, ...]


def _page(media, crop, rotation, unit, objects):
    def bounds(rect):
        x1, y1, x2, y2 = map(float, rect)
        if not all(map(math.isfinite, (x1, y1, x2, y2))):
            raise ValueError("Non-finite PDF page bounds.")
        return min(x1, x2), min(y1, y2), max(x1, x2), max(y1, y2)

    a, b, c, d = bounds(media)
    x, y, z, w = bounds(crop if crop is not None else media)
    width = (min(c, z) - max(a, x)) * unit
    height = (min(d, w) - max(b, y)) * unit
    if (not 0 < unit <= 75000 or not 0 < width < math.inf or not 0 < height < math.inf
            or rotation % 90):
        raise ValueError("Invalid PDF page size or rotation.")
    if rotation % 180:
        width, height = height, width
    return Page(width, height, tuple(objects))


def _reader_pages(data):
    from pypdf import PdfReader
    from pypdf.errors import PdfReadError
    from pypdf.generic import ArrayObject, IndirectObject, NullObject

    try:
        reader = PdfReader(io.BytesIO(data), strict=True)
    except PdfReadError as exc:
        raise ValueError("Unreadable PDF page tree.") from exc
    try:
        if reader.is_encrypted:
            raise ValueError("Cannot wrap an encrypted PDF.")
        pages = []
        for p in reader.pages:
            if len(pages) >= _MAX_PAGES:
                raise ValueError("Too many PDF pages.")
            refs = []
            if "/Contents" in p:
                contents = p.raw_get("/Contents")
                target = contents.get_object()
                if isinstance(target, ArrayObject):
                    refs = list(target)
                elif not isinstance(target, NullObject):
                    refs = [contents]
                if any(not isinstance(ref, IndirectObject) for ref in refs):
                    raise ValueError("Expected indirect PDF page streams.")
            pages.append(_page(p.mediabox, p.cropbox, p.rotation, float(p.user_unit),
                               (ref.idnum for ref in refs)))
        return pages
    except PdfReadError as exc:
        raise ValueError("Unreadable PDF page tree.") from exc
    finally:
        reader.close()


def _simple_pages(data):
    """Core reader for direct page attributes, including inherited boxes and nested /Kids."""
    offsets, trailer, _, compressed = _parse_xref_and_trailer_full(data)
    pages, seen = [], set()

    def obj(number):
        return _read_obj_bytes(data, offsets, int(number), compressed_refs=compressed)

    def box(body, name, default):
        match = re.search(rb"/" + name + rb"\b\s*(?:\[([^\]]*)\]|" + _REF + rb")", body)
        if not match:
            return default
        values = match[1]
        if values is None:
            values = re.search(rb"\[([^\]]*)\]", obj(match[2]))[1]
        return values.split()

    def visit(number, depth=0, media=None, crop=None, rotation=0):
        if number in seen or depth > 64 or len(seen) >= 2 * _MAX_PAGES:
            raise ValueError("Invalid or oversized PDF page tree.")
        seen.add(number)
        body = obj(number)
        media = box(body, b"MediaBox", media)
        crop = box(body, b"CropBox", crop)
        turn = re.search(rb"/Rotate\s+([+-]?\d+)\b", body)
        if turn:
            rotation = int(turn[1])
        if re.search(rb"/Type\s*/Pages\b", body):
            kids = box(body, b"Kids", None)
            if not kids or len(kids) % 3 or any(v != b"R" for v in kids[2::3]):
                raise ValueError("Unsupported PDF page tree. Install aidf[pdf].")
            for child in kids[::3]:
                visit(int(child), depth + 1, media, crop, rotation)
            return
        if not media or not re.search(rb"/Type\s*/Page\b", body) or len(pages) >= _MAX_PAGES:
            raise ValueError("Invalid or unsupported PDF page. Install aidf[pdf].")
        streams = re.search(rb"/Contents\b\s*(?:\[([^\]]*)\]|" + _REF + rb")", body)
        refs = []
        if streams:
            array = streams[1]
            if array is None:
                single = obj(streams[2])
                indirect = re.match(rb"\d+\s+\d+\s+obj\s*\[([^\]]*)\]", single)
                if indirect:
                    array = indirect[1]
                else:
                    refs = [int(streams[2])]
            if array is not None:
                refs = [int(key) for key in re.findall(_REF, array)]
        scale = re.search(rb"/UserUnit\s+([.\d]+)", body)
        pages.append(_page(media, crop, rotation, float(scale[1]) if scale else 1, refs))

    catalog = obj(trailer["Root"].split()[0])
    root = re.search(rb"/Pages\s+" + _REF, catalog)
    if root is None:
        raise ValueError("Missing PDF page tree.")
    visit(int(root[1]))
    return pages


def physical_pages(data):
    try:
        try:
            pages = _reader_pages(data)
        except ImportError:
            pages = _simple_pages(data)
    except (KeyError, IndexError, TypeError, AttributeError, RecursionError) as exc:
        raise ValueError("Unsupported PDF page tree.") from exc
    if not pages:
        raise ValueError("Expected at least one physical PDF page.")
    return pages


def page_descriptors(pages):
    return [{"index": i, "width": p.width, "height": p.height, "unit": "pt", "label": str(i + 1)}
            for i, p in enumerate(pages)]


def decoded_page_text(data):
    """Read active page text using font mappings, or report an unavailable comparison."""
    if len(data) > 100 * 1024 * 1024:
        return None
    try:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(data), strict=True)
        try:
            pages = []
            total = 0
            for page in reader.pages:
                if len(pages) >= 300:
                    return None
                value = page.extract_text()
                total += len(value)
                if total > 500000 or _has_controls(value):
                    return None
                pages.append(value)
            return pages or None
        finally:
            reader.close()
    except Exception:
        # Includes missing optional dependency and unsupported font encodings.
        # No raw glyph IDs should become searchable words in either case.
        return None


def _has_controls(value):
    return re.search(r"[\x00-\x08\x0b\x0e-\x1f\x7f-\x9f]", value) is not None


def basic_regions(data):
    """Group only active content streams by their page, including blank pages."""
    from .pdf_engine import _text_from_objects

    offsets, _, _, compressed = _parse_xref_and_trailer_full(data)
    pages, missing, encoded = [], [], []
    decoded = None
    streams = characters = references = regions = 0
    for number, page in enumerate(physical_pages(data), 1):
        references += len(page.contents)
        if references > 20000:
            raise ValueError("Too many PDF content streams.")
        objects = (_read_obj_bytes(data, offsets, ref, compressed_refs=compressed) for ref in page.contents)
        texts = _text_from_objects(objects)
        streams += len(texts)
        if any(_has_controls(t) for t in texts):
            if not encoded:
                decoded = decoded_page_text(data)
            encoded.append(number)
            texts = [decoded[number - 1].strip()] if decoded and number <= len(decoded) else []
            texts = list(filter(None, texts))
        characters += sum(map(len, texts))
        if characters > 500000:
            raise ValueError("PDF text limit exceeded.")
        lines = [line.strip() for value in texts for line in value.splitlines() if line.strip()]
        regions += len(lines)
        if regions > 20000:
            raise ValueError("PDF text region limit exceeded.")
        if not lines:
            missing.append(number)
        pages.append([{"text": line} for line in lines])
    return pages, {
        "method": "pdf_text_streams", "status": "partial" if any(pages) else "no_text",
        "text_streams": streams, "page_count": len(pages), "pages_without_text": missing,
        "encoded_pages": encoded,
        "image_marker": bool(re.search(rb"/Subtype\s*/Image\b", data)),
    }
