# PDF layout and OCR

Both extraction modes keep one section per source page, including blank pages. Use the optional layout backend for bounding boxes. The default converter reads the content streams of each active page. When raw glyph codes contain control characters, it tries font decoding with pypdf. Without a readable mapping the page stays empty and is flagged for review.

## Text PDFs

Install the layout extra in a virtual environment from the project root.

```bash
python -m pip install '.[layout]'
aidf convert report.pdf --pdf-backend layout -o report.aidf.pdf
aidf verify report.aidf.pdf --json
```

The layout backend uses [PDFium](https://pypdfium2.readthedocs.io/en/stable/python_api.html) to recover lines and glyph bounds. It keeps spaces within a line and splits wide gaps between table cells or columns. If character offsets and Unicode text lengths differ, it falls back to PDFium rectangles. Each region is a literal paragraph, including text that resembles Markdown.

For preserved native layout PDFs, `visual-check` compares the words from pypdf with the extracted paragraphs in page order. Only whitespace is normalized. Missing pypdf or unreadable text can make the result inconclusive. A match covers selectable text only. Review images, occluded text and reading order separately.

## Scanned pages

The `ocr` extra includes layout extraction. For Python 3.12, the [tesserocr wheels](https://pypi.org/project/tesserocr/) can supply the local OCR engine. Provide language data separately. The converter never downloads models or sends page content to a service.

```bash
python -m pip install '.[ocr]'
export TESSDATA_PREFIX=/path/to/trusted/tessdata
aidf convert scan.pdf --ocr --ocr-language eng -o scan.aidf.pdf
```

Set the directory to one containing `eng.traineddata` for English. For multiple installed languages, use a code such as `eng+fra`. Install the data before starting conversion. Missing packages, invalid language codes and missing models fail explicitly.

For the English benchmark, use the [Tesseract fast English model](https://github.com/tesseract-ocr/tessdata_fast/blob/main/eng.traineddata). This example downloads it once to a temporary directory and checks the checksum of the tested model. If the checksum changes, stop and review the new artifact.

```bash
export TESSDATA_PREFIX="$(mktemp -d)"
curl --fail --location --silent --show-error \
  https://raw.githubusercontent.com/tesseract-ocr/tessdata_fast/main/eng.traineddata \
  -o "$TESSDATA_PREFIX/eng.traineddata"
echo "7d4322bd2a7749724879683fc3912cb542f19906c83bcc1a52132556427170b2  $TESSDATA_PREFIX/eng.traineddata" | shasum -a 256 -c -
```

The `--ocr` flag enables layout extraction and runs Tesseract only on pages with no native text regions. A text header can prevent OCR of an image on the same page. Inspect mixed pages independently. A blank page may still yield no text after OCR.

## Reading the result

```python
from aidf import convert_file_to_aidf

doc = convert_file_to_aidf("report.pdf", pdf_backend="layout", ocr=True)
print(doc.semantic["extraction"])
for node in doc.semantic["nodes"]:
    if "source_bbox" in node:
        print(node["source_page"], node["source_bbox"], node["source_method"])
```

| Field | Meaning |
|---|---|
| `manifest.pages`, XMP `pageCount` | Physical pages in the output PDF |
| `manifest.data_pages` | Pages in the reflowed data view of a preserved PDF. Older files may only have `pages` for this view. |
| `source_page` | One-based page number in the input PDF |
| `source_bbox` | Region bounds in PDF canvas units, ordered left, bottom, right, top. The origin is normally at the lower left. |
| `source_method` | `pdfium` for native text or `tesseract` for OCR |
| `ocr_confidence` | Tesseract line score from 0 to 100. Treat it as a review signal. |
| `page`, `bbox` | Zero-based page number and box in the generated AIDF data view |
| `pages_without_text` | One-based source pages still missing extracted text |
| `ocr_pages` | One-based source pages on which OCR was attempted |
| `mixed_content_pages` | One-based pages with selectable text and an image object. Review the image separately for omitted text. |

Extraction status describes **page coverage only**. `complete` means every source page produced at least one region. `partial` means some pages produced no regions. `no_text` means no page produced a region. Strict verification flags missing pages and OCR for review. Source coordinates describe the original extraction. Later text edits can diverge from the cited area.

Review multi-column order, table structure, units, signs, rotated text, hidden text and omitted images against the original. The backend does not recover the authoring file's structure. OCR can misread or omit values. Process untrusted PDFs in an isolated worker with OS-enforced limits. PDFium and Tesseract are native libraries. The local backend serializes its PDFium calls across threads and limits inputs to 64 MiB, 300 pages, 500,000 extracted characters, 20,000 regions, 50 OCR attempts and 16 million raster pixels per OCR page. Recognition requests a 30-second timeout per page. These checks do not replace process isolation.

## Reproduce the checks

```bash
python -m unittest discover -s tests -p 'test_layout*.py' -v
python -m benchmarks.layout
python -m benchmarks.layout --ocr
# On macOS with Swift and Node.js available
python -m unittest discover -s tests -p check_layout_pdfkit.py -v
```

The synthetic native fixture has 10 labeled text regions across three pages, including two aligned columns and a blank middle page. The image-only invoice contains two labeled lines. Each label specifies expected text, page and a text origin. The benchmark measures exact page-and-text recall and precision, lower-left box location within six PDF units of the labeled origin on each axis, page coverage and page-specific numeric token counts. Its exit code is nonzero on any mismatch or failed signed-source verification.

An isolated run with Python 3.12, pypdfium2 5.16.1, tesserocr 2.13.0 and Pillow 12.3.0 matched 10/10 native regions and 2/2 OCR lines, with all 6 numeric tokens and all 12 origin checks passing. PDFKit also matched the original and wrapped three-page fixture for text, geometry and pixel values at 144 dpi. These are regression checks on synthetic examples. Measure accuracy on a representative labeled corpus before choosing deployment thresholds.

## Versioned corpus

The [v1 corpus and reader checks](READER_QUALIFICATION.md) compare both extraction paths on eight controlled documents. The default matched 42 of 54 phrases. Layout with English OCR matched 52. Both missed the invoice number and total in a raster image below selectable text even though the visual consistency check passed. Both read the two columns in the wrong order. See the [per-document misses](evidence/fidelity-v1.json).

The mixed-content warning is conservative. A logo can trigger it. PDFium object traversal can miss image-like content drawn as vector paths or in deeply nested forms. Even a page with no warning needs review when missing text could change a decision.
