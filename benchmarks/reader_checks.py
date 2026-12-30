"""Read only the synthetic PDF corpus, without accessing existing reader profiles."""
from __future__ import annotations

import io
import json
import subprocess
from contextlib import closing
from hashlib import sha256
from pathlib import Path

import pypdfium2
from pypdf import PdfReader, PdfWriter

from aidf import load_container, verify_container


def digest(data):
    return sha256(data).hexdigest()


def pixels(raw):
    result = []
    with pypdfium2.PdfDocument(raw) as doc:
        for i in range(len(doc)):
            with closing(doc[i]) as page, closing(page.render(scale=2)) as bitmap:
                data = bytes(bitmap.buffer)
                if min(data) == 255:
                    raise AssertionError("Unexpected blank page in synthetic fixture")
                result.append([bitmap.width, bitmap.height, page.get_rotation(), digest(data)])
    return result


def attachments(raw):
    reader = PdfReader(io.BytesIO(raw))
    names = sorted((str(name), digest(data)) for name, streams in reader.attachments.items()
                   for data in streams)
    associated = []
    for ref in reader.trailer["/Root"].get("/AF", []):
        spec = ref.get_object()
        associated.append((str(spec.get("/UF", spec["/F"])), digest(spec["/EF"]["/F"].get_data())))
    return names, sorted(associated)


def signature_record(raw):
    fields = PdfReader(io.BytesIO(raw)).get_fields() or {}
    if "TestApproval" not in fields:
        return None
    value = fields["TestApproval"]["/V"].get_object()
    a, b, c, d = value["/ByteRange"]
    if a != 0 or not 0 < b < c < c + d <= len(raw):
        return None
    return [digest(raw[:b] + raw[c:c+d]), digest(value["/Contents"].original_bytes)]


def inspect_copy(source, wrapped, saved, public, expected, baseline):
    names, associated = attachments(saved)
    source_names, source_associated = attachments(source)
    signed = signature_record(source)
    result = {
        "same_file_as_wrapper": saved == wrapped,
        "source_prefix": saved.startswith(source),
        "source_attachments_present": all(item in names for item in source_names),
        "name_tree_exact": names == sorted(source_names + expected),
        "associated_files_exact": associated == sorted(source_associated + expected),
        "original_signature_bytes_match": signature_record(saved) == signed if signed else None,
        "pdfium_page_hashes_match": pixels(saved) == baseline,
    }
    try:
        checks = verify_container(load_container(saved), public)
        result["aidf_valid"] = checks["valid"]
        result["source_status"] = checks["source_pdf_status"]
    except (KeyError, ValueError, TypeError, RuntimeError) as exc:
        result["aidf_valid"] = False
        result["load_error"] = type(exc).__name__
    result["preserved"] = all(result[k] is not False for k in (
        "source_prefix", "source_attachments_present", "name_tree_exact", "associated_files_exact",
        "original_signature_bytes_match", "pdfium_page_hashes_match", "aidf_valid",
    )) and result.get("source_status") == "matched"
    return result


def rewrite(raw):
    out = io.BytesIO()
    PdfWriter(io.BytesIO(raw)).write(out)
    return out.getvalue()


def pdfkit(directories):
    script = Path(__file__).with_name("reader_pdfkit.swift")
    subprocess.run(["swift", "-module-cache-path", str(directories[0].parent / "swift-cache"),
                    str(script), *map(str, directories)], check=True, timeout=180)
    for folder in directories:
        hashes = json.loads((folder / "pdfkit.json").read_bytes())
        yield folder, {
            "wrapped_render_match": hashes["source"] == hashes["wrapped"],
            "resaved_render_match": hashes["source"] == hashes["resaved"],
        }


def chrome_view(page, path):
    """Measure a stable page-1 viewport inside Chrome's own PDF viewer."""
    from PIL import Image

    page.goto(path.as_uri())
    for _ in range(40):
        frame = next((f for f in page.frames if f.url.startswith("chrome-extension://")), None)
        if frame:
            break
        page.wait_for_timeout(100)
    else:
        raise RuntimeError("Chrome did not open its built-in PDF viewer")
    frame.locator("cr-icon-button#save").wait_for(timeout=10000)
    last = None
    for _ in range(24):
        page.wait_for_timeout(150)
        shot = page.screenshot(clip={"x": 380, "y": 106, "width": 750, "height": 820})
        with Image.open(io.BytesIO(shot)) as image:
            counts = image.convert("L").histogram()
        if counts[255] > 250000 and sum(counts[:30]) > 100 and last == shot:
            return digest(shot), frame
        last = shot
    raise RuntimeError("Chrome viewer did not produce a stable nonblank viewport")


def chrome(directories):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome", headless=True,
                                             args=["--disable-background-networking"])
        try:
            for folder in directories:
                page = browser.new_page(viewport={"width": 1280, "height": 1000}, accept_downloads=True)
                before, _ = chrome_view(page, folder / "source.pdf")
                wrapped, frame = chrome_view(page, folder / "wrapped.pdf")
                with page.expect_download(timeout=12000) as event:
                    frame.locator("cr-icon-button#save").click(timeout=5000)
                event.value.save_as(folder / "chrome.pdf")
                saved, _ = chrome_view(page, folder / "chrome.pdf")
                page.close()
                yield folder, {"version": browser.version, "wrapped_viewport_match": before == wrapped,
                               "resaved_viewport_match": before == saved}
        finally:
            browser.close()
