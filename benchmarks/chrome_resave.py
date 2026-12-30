"""Chrome PDF viewer form serialization using a test-only destination in a fresh profile."""

import argparse
import base64
import io
import json
import platform
from pathlib import Path
from tempfile import TemporaryDirectory

from PIL import Image, ImageChops
from playwright.sync_api import sync_playwright
from pypdf import PdfReader
from reportlab.lib.colors import black, red, white
from reportlab.pdfgen.canvas import Canvas

from aidf import convert_bytes_to_aidf, generate_hybrid_keypair

from .reader_checks import chrome_view, digest, inspect_copy, pixels

REFERENCE = "AIDF-48129"


def source():
    out = io.BytesIO()
    doc = Canvas(out, pagesize=(612, 792), invariant=1, pageCompression=0)
    doc.setFont("Helvetica-Bold", 24)
    doc.drawString(55, 730, "AIDF reader test")
    doc.setFont("Helvetica", 16)
    doc.drawString(55, 680, "Enter reference number")
    doc.setFillColor(red)
    doc.rect(54, 600, 324, 54, fill=1, stroke=0)
    doc.acroForm.textfield(
        name="reference",
        x=60,
        y=606,
        width=312,
        height=42,
        borderColor=black,
        textColor=black,
        fillColor=white,
        fontSize=20,
    )
    doc.showPage()
    doc.save()
    return out.getvalue()


def bounds(shot):
    # Ignore the thumbnail in the left sidebar. The sole red element on
    # the white page is the field border drawn by our fixture generator.
    with Image.open(io.BytesIO(shot)) as image:
        colors = image.convert("RGB")
        r, g, b = colors.split()
        mask = ImageChops.subtract(r, ImageChops.lighter(g, b)).point(
            lambda v: 255 if v > 175 else 0
        )
        mask.paste(0, (0, 0, 350, 1000))
        return mask.getbbox()


def edit_bytes(frame):
    # The native desktop file chooser cannot return a pathname in headless
    # mode. Provide only a temporary destination. The viewer still creates
    # the bytes through its normal "With your changes" command.
    frame.evaluate("""() => {
      window.testBlob = null;
      chrome.fileSystem.chooseEntry = (options, done) => {
        const writer = {
          truncate() { queueMicrotask(() => this.onwriteend?.()) },
          write(blob) {
            window.testBlob = blob;
            queueMicrotask(() => this.onwriteend?.());
          }
        };
        done({createWriter: callback => callback(writer)});
      };
    }""")
    frame.locator("button#save-edited").click()
    frame.wait_for_function("() => window.testBlob?.size > 0", timeout=5000)
    encoded = frame.evaluate("""async () => {
      const reader = new FileReader();
      return new Promise(resolve => {
        reader.onload = () => resolve(reader.result.split(',')[1]);
        reader.readAsDataURL(window.testBlob)
      });
    }""")
    return base64.b64decode(encoded, validate=True)


def compare_display(initial, edited):
    before = Image.open(io.BytesIO(initial))
    after = Image.open(io.BytesIO(edited))
    left, top, right, bottom = bounds(initial)
    # Exclude the sidebar preview and toolbar; compare the visible page.
    delta = ImageChops.difference(before, after).crop((380, 106, 1130, 926))
    changed = delta.getbbox()
    return bool(
        changed
        and bounds(edited) == bounds(initial)
        and changed[0] + 380 >= left
        and changed[1] + 106 >= top
        and changed[2] + 380 <= right
        and changed[3] + 106 <= bottom
    )


def run():
    from aidf import compare_resave

    original = source()
    key = generate_hybrid_keypair()
    wrapped = convert_bytes_to_aidf(
        original, "form.pdf", keypair=key, pdf_backend="layout"
    )
    with TemporaryDirectory() as tmp, sync_playwright() as pw:
        root = Path(tmp)
        (root / "source.pdf").write_bytes(original)
        (root / "form.pdf").write_bytes(wrapped.pdf_bytes)
        browser = pw.chromium.launch(
            channel="chrome", headless=True, args=["--disable-background-networking"]
        )
        try:
            page = browser.new_page(viewport={"width": 1280, "height": 1000})
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            native, _ = chrome_view(page, root / "source.pdf")
            baseline, frame = chrome_view(page, root / "form.pdf")
            initial = page.screenshot()
            left, top, right, bottom = bounds(initial)
            page.mouse.click((left + right) / 2, (top + bottom) / 2)
            page.keyboard.type(REFERENCE, delay=65)
            page.keyboard.press("Tab")
            frame.locator("cr-icon-button#save").click(timeout=5000)
            frame.locator("button#save-edited").wait_for(timeout=5000)
            saved = edit_bytes(frame)
            (root / "edited.pdf").write_bytes(saved)
            comparison = compare_resave(root / "form.pdf", root / "edited.pdf",
                                        trusted_keys=key.public_bundle())
            chrome_view(page, root / "edited.pdf")
            changed_only_field = compare_display(initial, page.screenshot())
            if errors:
                raise RuntimeError(errors)
            version = browser.version
        finally:
            browser.close()

    expected = [
        (f"aidf/{name}.json", digest(data)) for name, data in wrapped.raw_layers.items()
    ]
    checks = inspect_copy(
        original,
        wrapped.pdf_bytes,
        saved,
        key.public_bundle(),
        expected,
        pixels(original),
    )
    return {
        "browser": "Google Chrome headless",
        "version": version,
        "macos": platform.mac_ver()[0],
        "operation": "With your changes",
        "destination": "mock in-memory file picker",
        "native_picker_qualified": False,
        "synthetic_only": True,
        "original_sha256": digest(original),
        "wrapper_sha256": digest(wrapped.pdf_bytes),
        "saved_sha256": digest(saved),
        "layer_count": len(expected),
        "source_wrapper_viewport_equal": native == baseline,
        "edited_viewport_delta_within_field": changed_only_field,
        "before": PdfReader(io.BytesIO(wrapped.pdf_bytes))
        .get_fields()["reference"]
        .get("/V"),
        "after": PdfReader(io.BytesIO(saved)).get_fields()["reference"].get("/V"),
        "verification": checks,
        "comparison": comparison,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = run()
    result = json.dumps(report, indent=2)
    if args.output:
        args.output.write_text(result + "\n", encoding="utf-8")
    print(result)


if __name__ == "__main__":
    main()
