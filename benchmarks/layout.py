"""Reproducible PDF text, page and location checks on synthetic labels."""
from __future__ import annotations

import argparse
import io
import json
import re
from collections import Counter
from contextlib import closing
from importlib.metadata import version

from aidf import convert_bytes_to_aidf, generate_hybrid_keypair, load_container, verify_container
from aidf.pdf_engine import PageCanvas, write_hybrid_pdf


# Each tuple gives a PDF text origin in points and an exact expected string.
NATIVE = [
    [(50, 720, "Item description"), (340, 720, "Price USD"),
     (50, 680, "Coffee beans"), (340, 680, "24.50"),
     (50, 640, "Green tea"), (340, 640, "11.00"),
     (50, 590, "Grand total"), (340, 590, "35.50")],
    [],
    [(65, 720, "Delivery summary"), (65, 680, "Warehouse 521")],
]
SCANNED = [[(65, 690, "Invoice number 7412"), (65, 600, "Total USD 5300")]]


def fixture(labels, raster=False):
    pages = []
    for lines in labels:
        page = PageCanvas()
        for x, y, text in lines:
            page.text(x, y, text, size=22 if raster else 14)
        pages.append(page)
    raw = write_hybrid_pdf(pages, [], "Synthetic layout validation")
    if not raster:
        return raw
    import pypdfium2

    # Strip all searchable text by printing the synthetic page to an image PDF.
    output = io.BytesIO()
    with pypdfium2.PdfDocument(raw) as doc, closing(doc[0]) as page:
        with closing(page.render(scale=3)) as bitmap, bitmap.to_pil() as image:
            image.convert("RGB").save(output, "PDF", resolution=216)
    return output.getvalue()


def measure(labels, raster=False):
    source = fixture(labels, raster)
    key = generate_hybrid_keypair()
    wrapped = convert_bytes_to_aidf(
        source, "synthetic.pdf", keypair=key, pdf_backend="layout", ocr=raster,
    )
    doc = load_container(wrapped.pdf_bytes)
    report = verify_container(doc, key.public_bundle())
    extraction = doc.semantic["extraction"]
    pending = [n for n in doc.semantic["nodes"] if n["type"] == "paragraph"]
    detected = len(pending)
    expected = sum(len(page) for page in labels)
    expected_numbers, actual_numbers = Counter(), Counter()
    for node in pending:
        actual_numbers.update((node["source_page"], i) for i in re.findall(r"\d+(?:\.\d+)?", node["text"]))
    missing = []
    exact = localized = 0
    for number, lines in enumerate(labels, start=1):
        if not lines:
            missing.append(number)
        for x, y, text in lines:
            expected_numbers.update((number, i) for i in re.findall(r"\d+(?:\.\d+)?", text))
            match = next((n for n in pending if n["source_page"] == number and n["text"] == text), None)
            if match:
                pending.remove(match)
                exact += 1
                left, bottom, right, top = match["source_bbox"]
                if abs(left - x) <= 6 and abs(bottom - y) <= 6 and right > left and top > bottom:
                    localized += 1

    return {
        "pages": extraction["page_count"], "regions_expected": expected, "regions_found": detected,
        "exact_page_text_recall": exact / expected,
        "exact_page_text_precision": exact / detected if detected else 0.0,
        "located_within_6pt": localized / expected,
        "numeric_tokens_expected": sum(expected_numbers.values()),
        "numeric_tokens_match": expected_numbers == actual_numbers,
        "page_coverage_matches": extraction["page_count"] == len(labels) and extraction["pages_without_text"] == missing,
        "ocr_pages": extraction["ocr_pages"],
        "passed": (report["valid"] and report["source_pdf_status"] == "matched"
                   and len(labels) == extraction["page_count"] and extraction["pages_without_text"] == missing
                   and extraction["ocr_pages"] == ([1] if raster else [])
                   and expected == detected == exact == localized and expected_numbers == actual_numbers),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ocr", action="store_true", help="Include the raster English invoice")
    args = parser.parse_args()
    results = {"pdfium": version("pypdfium2"), "native": measure(NATIVE)}
    if args.ocr:
        results["tesserocr"] = version("tesserocr")
        results["ocr"] = measure(SCANNED, raster=True)
    print(json.dumps(results, indent=2))
    return 0 if results["native"]["passed"] and (not args.ocr or results["ocr"]["passed"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
